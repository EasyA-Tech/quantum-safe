// Detection rules: one regular expression per line of source.
//
// Each rule says which languages it applies to, what it finds and how it is used:
//   use:    key-exchange | encryption | signature | jwt | certificate | tls | ssh
//           | chain (a blockchain account or transaction key) | symmetric | hash
//           | pqc (already post-quantum) | agility (a seam that makes migration easier)
//   status: vulnerable (broken by Shor's algorithm on a large quantum computer)
//           | weak (classically broken, or halved by Grover)
//           | safe | pqc-disabled (post-quantum explicitly switched off)
//   conf:   high | medium | low (how sure a match is what the rule says)
//   ref:    the reference file (under references/) that says how to fix it
//
// `algo` and `use` may be functions of the regex match, for rules that read the
// algorithm out of a string literal.
//
// Rules are deliberately broad. The scan is an inventory for an agent (or person)
// to triage in context, not a verdict: see SKILL.md, "Triage".

const ALL_CODE = ['js', 'py', 'go', 'rs', 'java', 'cs', 'rb', 'php', 'swift', 'dart', 'c', 'sol', 'move'];

function r(id, langs, re, props) {
  return { id, langs: langs === '*' ? null : new Set(langs), re, conf: 'high', ...props };
}

// Maps an algorithm name found in a string to how it is used and whether it is at risk.
const ALGO_FACTS = {
  rsa: { algo: 'RSA', use: 'signature', status: 'vulnerable' },
  'rsa-pss': { algo: 'RSA-PSS', use: 'signature', status: 'vulnerable' },
  'rsa-oaep': { algo: 'RSA-OAEP', use: 'encryption', status: 'vulnerable' },
  dsa: { algo: 'DSA', use: 'signature', status: 'vulnerable' },
  ec: { algo: 'EC (ECDSA/ECDH)', use: 'signature', status: 'vulnerable' },
  ecdsa: { algo: 'ECDSA', use: 'signature', status: 'vulnerable' },
  ecdh: { algo: 'ECDH', use: 'key-exchange', status: 'vulnerable' },
  dh: { algo: 'Diffie-Hellman', use: 'key-exchange', status: 'vulnerable' },
  diffiehellman: { algo: 'Diffie-Hellman', use: 'key-exchange', status: 'vulnerable' },
  ed25519: { algo: 'Ed25519', use: 'signature', status: 'vulnerable' },
  ed448: { algo: 'Ed448', use: 'signature', status: 'vulnerable' },
  eddsa: { algo: 'EdDSA', use: 'signature', status: 'vulnerable' },
  x25519: { algo: 'X25519', use: 'key-exchange', status: 'vulnerable' },
  x448: { algo: 'X448', use: 'key-exchange', status: 'vulnerable' },
  xdh: { algo: 'X25519/X448', use: 'key-exchange', status: 'vulnerable' },
  secp256k1: { algo: 'ECDSA secp256k1', use: 'signature', status: 'vulnerable' },
};

function fact(name, fallbackUse) {
  const f = ALGO_FACTS[String(name).toLowerCase()];
  if (f) return f;
  if (/^ml-?kem|^ml-?dsa|^slh-?dsa|kyber|dilithium|falcon|sphincs|fn-?dsa|hqc|frodo|ntru|mceliece|xwing/i.test(name)) {
    return { algo: name, use: 'pqc', status: 'safe' };
  }
  return { algo: name, use: fallbackUse, status: 'vulnerable' };
}

const fromCapture = (group, fallbackUse) => ({
  algo: (m) => fact(m[group], fallbackUse).algo,
  use: (m) => fact(m[group], fallbackUse).use,
  status: (m) => fact(m[group], fallbackUse).status,
});

const SIG = 'RSA/ECDSA/EdDSA (depends on the key)';

export const RULES = [
  // ───────────────────────── Already post-quantum (inventory, not problems) ─────────────────────────
  r('pqc.algorithm-name', ALL_CODE.concat('config'),
    /\b(ML[-_]?KEM[-_]?(512|768|1024)|ML[-_]?DSA[-_]?(44|65|87)|SLH[-_]?DSA[-_A-Za-z0-9]*|X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024|X25519Kyber768(Draft00)?|XWing\w*|mlkem768x25519|sntrup761x25519|FN[-_]?DSA|Kyber(512|768|1024)|Dilithium[235]|Falcon[-_]?(512|1024)|SPHINCS\+?)(?![0-9])/i,
    { algo: (m) => m[1], use: 'pqc', status: 'safe', ref: 'algorithms.md' }),
  r('pqc.library', ALL_CODE,
    /(@noble\/post-quantum|crypto\/ml(?:kem|dsa)|\/mldsa\b|\/slhdsa\b|cloudflare\/circl\/(kem|sign)|liboqs|\boqs\b|pqcrypto|ml_kem|ml_dsa|slh_dsa|org\.bouncycastle\.pqc|oqs-provider|CryptoKit\.(MLKEM|MLDSA)|\bMLKem\b|\bMLDsa\b|\bSlhDsa\b)/,
    { algo: 'post-quantum library', use: 'pqc', status: 'safe', ref: 'algorithms.md' }),

  // ───────────────────────── Post-quantum switched off ─────────────────────────
  r('tls.go-pq-disabled', '*', /GODEBUG[^\n]*\b(tlsmlkem|tlskyber|tlssecpmlkem)=0/,
    { algo: 'Go TLS hybrid key exchange', use: 'tls', status: 'pqc-disabled', ref: 'tls-and-infra.md',
      hint: 'This switches off the hybrid post-quantum key exchange Go turns on by default. Remove it unless a peer is known to break.' }),
  r('tls.chrome-pq-disabled', '*', /(PostQuantumKeyAgreementEnabled|enable-tls13-kyber)[^\n]*(false|disabled|0)\b/i,
    { algo: 'browser hybrid key exchange', use: 'tls', status: 'pqc-disabled', ref: 'tls-and-infra.md' }),

  // ───────────────────────── JavaScript / TypeScript ─────────────────────────
  r('js.node.generate-key-pair', ['js'],
    /generateKeyPair(?:Sync)?\(\s*['"`](rsa-pss|rsa|dsa|ec|ed25519|ed448|x25519|x448|dh)['"`]/i,
    { ...fromCapture(1, 'signature'), ref: 'languages/javascript.md' }),
  r('js.node.ecdh', ['js'], /\b(createECDH|createDiffieHellman(?:Group)?|getDiffieHellman)\s*\(/,
    { algo: (m) => (m[1] === 'createECDH' ? 'ECDH' : 'Diffie-Hellman'), use: 'key-exchange', status: 'vulnerable', ref: 'languages/javascript.md' }),
  r('js.node.diffie-hellman', ['js'], /\bcrypto\.diffieHellman\s*\(/,
    { algo: 'ECDH/X25519 (depends on the keys)', use: 'key-exchange', status: 'vulnerable', ref: 'languages/javascript.md' }),
  r('js.node.rsa-encrypt', ['js'], /\b(publicEncrypt|privateDecrypt|privateEncrypt|publicDecrypt)\s*\(/,
    { algo: 'RSA', use: 'encryption', status: 'vulnerable', ref: 'languages/javascript.md' }),
  r('js.node.sign', ['js'], /\b(createSign|createVerify)\s*\(|\bcrypto\.(sign|verify)\s*\(/,
    { algo: SIG, use: 'signature', status: 'vulnerable', conf: 'medium', ref: 'languages/javascript.md' }),
  r('js.webcrypto.algorithm', ['js'],
    /name\s*:\s*['"`](RSA-OAEP|RSASSA-PKCS1-v1_5|RSA-PSS|ECDSA|ECDH|Ed25519|X25519|Ed448|X448)['"`]/,
    { algo: (m) => m[1], use: (m) => (/OAEP/.test(m[1]) ? 'encryption' : /ECDH|X25519|X448/.test(m[1]) ? 'key-exchange' : 'signature'),
      status: 'vulnerable', ref: 'languages/javascript.md' }),
  r('js.named-curve', ['js'], /namedCurve\s*:\s*['"`](P-256|P-384|P-521|prime256v1|secp256r1|secp384r1|secp256k1)['"`]/,
    { algo: (m) => `EC ${m[1]}`, use: 'signature', status: 'vulnerable', conf: 'medium', ref: 'languages/javascript.md' }),
  r('js.forge', ['js'], /\bforge\.pki\.(rsa|ed25519)|\bpki\.rsa\.generateKeyPair|forge\.pki\.publicKeyFromPem/,
    { algo: 'RSA (node-forge)', use: 'signature', status: 'vulnerable', ref: 'languages/javascript.md' }),
  r('js.node-rsa', ['js'], /new\s+NodeRSA\s*\(/, { algo: 'RSA (node-rsa)', use: 'encryption', status: 'vulnerable', ref: 'languages/javascript.md' }),
  r('js.elliptic', ['js'], /new\s+(?:\w+\.)?(EC|ec|EdDSA|eddsa)\s*\(\s*['"`](secp256k1|p256|p384|p521|ed25519|curve25519)['"`]/,
    { algo: (m) => `elliptic ${m[2]}`, use: (m) => (m[2] === 'curve25519' ? 'key-exchange' : 'signature'), status: 'vulnerable', ref: 'languages/javascript.md' }),
  r('js.noble-curves', ['js'],
    /['"`]@noble\/(?:curves\/(secp256k1|ed25519|ed448|p256|p384|p521|nist|bls12-381|bn254)(?:\.js)?|(secp256k1|ed25519|bls12-381))['"`]/,
    { algo: (m) => `@noble ${m[1] || m[2]}`, use: 'signature', status: 'vulnerable', ref: 'languages/javascript.md',
      hint: 'Check which functions are imported: getSharedSecret/x25519 is key exchange, sign/verify is signatures.' }),
  r('js.nacl', ['js'], /\b(nacl|tweetnacl)\.(sign|box|scalarMult)\b|\bsodium\.crypto_(sign|box|kx|scalarmult|seal)\w*/,
    { algo: (m) => (/sign/.test(m[0]) ? 'Ed25519 (NaCl)' : 'X25519 (NaCl)'), use: (m) => (/sign/.test(m[0]) ? 'signature' : /box|seal/.test(m[0]) ? 'encryption' : 'key-exchange'),
      status: 'vulnerable', ref: 'languages/javascript.md' }),
  r('js.webauthn', ['js'], /\bpubKeyCredParams\b|navigator\.credentials\.(create|get)\s*\(/,
    { algo: 'WebAuthn / passkeys (ES256, RS256)', use: 'signature', status: 'vulnerable', conf: 'medium', ref: 'jwt-and-pki.md',
      hint: 'Passkeys sign with ES256 today. Nothing to change in app code yet; keep the accepted algorithm list configurable.' }),

  // ───────────────────────── Python ─────────────────────────
  r('py.cryptography.rsa', ['py'], /\brsa\.generate_private_key\s*\(|\bpadding\.OAEP\s*\(|\bpadding\.PSS\s*\(|\bpadding\.PKCS1v15\s*\(/,
    { algo: 'RSA', use: (m) => (/OAEP/.test(m[0]) ? 'encryption' : 'signature'), status: 'vulnerable', ref: 'languages/python.md' }),
  r('py.cryptography.ec', ['py'], /\bec\.(generate_private_key|derive_private_key|ECDSA|ECDH|SECP256R1|SECP384R1|SECP521R1|SECP256K1)\b/,
    { algo: (m) => `EC ${m[1]}`, use: (m) => (m[1] === 'ECDH' ? 'key-exchange' : 'signature'), status: 'vulnerable', ref: 'languages/python.md' }),
  r('py.cryptography.edx', ['py'], /\b(Ed25519|Ed448|X25519|X448)Private(Key|Key\.generate)\b/,
    { algo: (m) => m[1], use: (m) => (m[1].startsWith('X') ? 'key-exchange' : 'signature'), status: 'vulnerable', ref: 'languages/python.md' }),
  r('py.cryptography.dh-dsa', ['py'], /\b(dh\.generate_parameters|dh\.DHParameterNumbers|dsa\.generate_private_key)\b/,
    { algo: (m) => (m[1].startsWith('dsa') ? 'DSA' : 'Diffie-Hellman'), use: (m) => (m[1].startsWith('dsa') ? 'signature' : 'key-exchange'), status: 'vulnerable', ref: 'languages/python.md' }),
  r('py.pycryptodome', ['py'], /\b(RSA\.(generate|import_key|importKey|construct)|PKCS1_OAEP\.new|PKCS1_v1_5\.new|ECC\.(generate|import_key|construct)|DSS\.new|pss\.new|DSA\.generate)\s*\(/,
    { algo: (m) => (m[1].startsWith('ECC') || m[1].startsWith('DSS') ? 'ECDSA' : m[1].startsWith('DSA') ? 'DSA' : 'RSA'),
      use: (m) => (/OAEP|PKCS1_v1_5/.test(m[1]) ? 'encryption' : 'signature'), status: 'vulnerable', ref: 'languages/python.md' }),
  r('py.rsa-lib', ['py'], /\brsa\.(newkeys|encrypt|sign|PrivateKey\.load_pkcs1)\s*\(/,
    { algo: 'RSA (python-rsa)', use: (m) => (m[1] === 'encrypt' ? 'encryption' : 'signature'), status: 'vulnerable', ref: 'languages/python.md' }),
  r('py.ecdsa-lib', ['py'], /\b(SigningKey\.(generate|from_string|from_pem)|ecdsa\.(SECP256k1|NIST256p|NIST384p|Ed25519))\b/,
    { algo: 'ECDSA (python-ecdsa)', use: 'signature', status: 'vulnerable', ref: 'languages/python.md' }),
  r('py.nacl', ['py'], /\bnacl\.(signing\.SigningKey|public\.(PrivateKey|Box|SealedBox))\b|\bfrom nacl\.(signing|public) import\b/,
    { algo: (m) => (/sign/.test(m[0]) ? 'Ed25519 (PyNaCl)' : 'X25519 (PyNaCl)'), use: (m) => (/sign/.test(m[0]) ? 'signature' : 'encryption'), status: 'vulnerable', ref: 'languages/python.md' }),
  r('py.paramiko', ['py'], /\bparamiko\.(RSAKey|ECDSAKey|Ed25519Key|DSSKey)\b/,
    { algo: (m) => `SSH ${m[1].replace('Key', '')} key`, use: 'signature', status: 'vulnerable', ref: 'tls-and-infra.md' }),
  r('py.ssl-curve', ['py'], /\.set_ecdh_curve\s*\(/, { algo: 'TLS ECDH group', use: 'tls', status: 'vulnerable', ref: 'tls-and-infra.md' }),

  // ───────────────────────── Go ─────────────────────────
  r('go.rsa', ['go'], /\brsa\.(GenerateKey|GenerateMultiPrimeKey|EncryptOAEP|EncryptPKCS1v15|DecryptOAEP|DecryptPKCS1v15|SignPKCS1v15|SignPSS|VerifyPKCS1v15|VerifyPSS)\s*\(/,
    { algo: 'RSA', use: (m) => (/crypt/.test(m[1]) ? 'encryption' : 'signature'), status: 'vulnerable', ref: 'languages/go.md' }),
  r('go.ecdsa', ['go'], /\becdsa\.(GenerateKey|Sign|SignASN1|Verify|VerifyASN1)\s*\(|\belliptic\.(P224|P256|P384|P521)\s*\(/,
    { algo: 'ECDSA', use: 'signature', status: 'vulnerable', ref: 'languages/go.md' }),
  r('go.ed25519', ['go'], /\bed25519\.(GenerateKey|Sign|Verify|NewKeyFromSeed)\s*\(/,
    { algo: 'Ed25519', use: 'signature', status: 'vulnerable', ref: 'languages/go.md' }),
  r('go.ecdh', ['go'], /\becdh\.(P256|P384|P521|X25519)\s*\(\)|\bcurve25519\.(X25519|ScalarMult|ScalarBaseMult)\b/,
    { algo: (m) => (m[1] || 'X25519'), use: 'key-exchange', status: 'vulnerable', ref: 'languages/go.md' }),
  r('go.dsa', ['go'], /\bdsa\.(GenerateKey|GenerateParameters|Sign)\s*\(/, { algo: 'DSA', use: 'signature', status: 'vulnerable', ref: 'languages/go.md' }),
  r('go.tls-curves', ['go'], /\bCurvePreferences\s*:|\btls\.(CurveP256|CurveP384|CurveP521|X25519)\b(?!MLKEM)/,
    { algo: 'TLS key exchange groups', use: 'tls', status: 'vulnerable', conf: 'medium', ref: 'tls-and-infra.md',
      hint: 'An explicit CurvePreferences list without tls.X25519MLKEM768 turns the hybrid default off.' }),
  r('go.x509-issue', ['go'], /\bx509\.(CreateCertificate|CreateCertificateRequest|CreateRevocationList)\s*\(/,
    { algo: SIG, use: 'certificate', status: 'vulnerable', conf: 'medium', ref: 'jwt-and-pki.md',
      hint: 'The algorithm comes from the signing key (a crypto.Signer, often in a KMS or HSM): find where that key is made.' }),
  r('go.x509-sigalg', ['go'], /\bx509\.(SHA(?:256|384|512)WithRSA(?:PSS)?|ECDSAWithSHA(?:256|384|512)|PureEd25519|DSAWithSHA\d+)\b/,
    { algo: (m) => m[1], use: 'certificate', status: 'vulnerable', ref: 'jwt-and-pki.md' }),
  r('go.pkcs7', ['go'], /\bpkcs7\.(Encrypt|Decrypt|DegenerateCertificate|NewSignedData|Sign)\w*\s*\(|\.(Decrypt)\s*\([^)]*\bpkcs7\b/,
    { algo: (m) => (/crypt/i.test(m[1] || m[2]) ? 'RSA key transport (PKCS#7/CMS)' : SIG), use: (m) => (/crypt/i.test(m[1] || m[2]) ? 'encryption' : 'signature'), status: 'vulnerable', ref: 'jwt-and-pki.md',
      hint: 'PKCS#7/CMS enveloped data (SCEP, S/MIME) wraps the content key with RSA: recorded traffic can be decrypted later.' }),
  r('go.tls-min', ['go'], /\bMinVersion\s*:\s*tls\.VersionTLS1[0-2]\b/,
    { algo: 'TLS 1.2 or lower allowed', use: 'tls', status: 'vulnerable', conf: 'low', ref: 'tls-and-infra.md',
      hint: 'Hybrid key exchange exists only in TLS 1.3: a client that offers TLS 1.2 gets classical ECDHE. Raise to TLS 1.3 when clients allow.' }),
  r('go.ssh', ['go'], /\bssh\.(ParsePrivateKey|NewSignerFromKey|NewSignerFromSigner|ParseAuthorizedKey)\s*\(|\bKeyExchanges\s*:/,
    { algo: (m) => (/KeyExchanges/.test(m[0]) ? 'SSH key exchange' : 'SSH keys'), use: (m) => (/KeyExchanges/.test(m[0]) ? 'ssh' : 'signature'), status: 'vulnerable', conf: 'medium', ref: 'tls-and-infra.md' }),

  // ───────────────────────── Rust ─────────────────────────
  r('rs.rsa', ['rs'], /\bRsaPrivateKey::(new|from_pkcs1_pem|from_pkcs8_pem)|\bPkcs1v15Encrypt\b|\bOaep::new|\bopenssl::rsa::Rsa\b|\bRsa::generate\b/,
    { algo: 'RSA', use: (m) => (/Encrypt|Oaep/.test(m[0]) ? 'encryption' : 'signature'), status: 'vulnerable', ref: 'languages/rust.md' }),
  r('rs.ec', ['rs'], /\b(p256|p384|p521|k256)::(ecdsa|ecdh|SecretKey|PublicKey)\b|\bsecp256k1::(Secp256k1|SecretKey|Message)\b/,
    { algo: (m) => `EC ${m[1] || 'secp256k1'}`, use: (m) => (m[2] === 'ecdh' ? 'key-exchange' : 'signature'), status: 'vulnerable', ref: 'languages/rust.md' }),
  r('rs.dalek', ['rs'], /\b(ed25519_dalek|x25519_dalek|curve25519_dalek)::/,
    { algo: (m) => (m[1].startsWith('ed') ? 'Ed25519' : 'X25519'), use: (m) => (m[1].startsWith('ed') ? 'signature' : 'key-exchange'), status: 'vulnerable', ref: 'languages/rust.md' }),
  r('rs.ring', ['rs'], /\bring::(signature::(ECDSA_\w+|ED25519|RSA_\w+|EcdsaKeyPair|Ed25519KeyPair|RsaKeyPair)|agreement::(X25519|ECDH_P256|ECDH_P384))/,
    { algo: (m) => m[2] || m[3], use: (m) => (m[3] ? 'key-exchange' : 'signature'), status: 'vulnerable', ref: 'languages/rust.md' }),
  r('rs.rustls-groups', ['rs'], /\bkx_groups\s*[:=]|\bwith_kx_groups\b/,
    { algo: 'TLS key exchange groups', use: 'tls', status: 'vulnerable', conf: 'medium', ref: 'tls-and-infra.md' }),

  // ───────────────────────── JVM (Java, Kotlin, Scala) ─────────────────────────
  r('java.keypairgen', ['java'], /KeyPairGenerator\.getInstance\(\s*"([A-Za-z0-9-]+)"/,
    { ...fromCapture(1, 'signature'), ref: 'languages/java.md' }),
  r('java.cipher-rsa', ['java'], /Cipher\.getInstance\(\s*"(RSA|ECIES)[^"]*"/,
    { algo: (m) => m[1], use: 'encryption', status: 'vulnerable', ref: 'languages/java.md' }),
  r('java.signature', ['java'], /Signature\.getInstance\(\s*"([^"]*(RSA|ECDSA|DSA|EdDSA|Ed25519|Ed448)[^"]*)"/,
    { algo: (m) => m[1], use: 'signature', status: 'vulnerable', ref: 'languages/java.md' }),
  r('java.keyagreement', ['java'], /KeyAgreement\.getInstance\(\s*"(ECDH|DH|DiffieHellman|X25519|X448|XDH)"/,
    { algo: (m) => m[1], use: 'key-exchange', status: 'vulnerable', ref: 'languages/java.md' }),
  r('java.ec-spec', ['java'], /(ECGenParameterSpec|NamedParameterSpec)\(\s*"([^"]+)"/,
    { algo: (m) => m[2], use: (m) => (/^X/i.test(m[2]) ? 'key-exchange' : 'signature'), status: (m) => fact(m[2]).status, ref: 'languages/java.md' }),
  r('java.named-groups', ['java', 'config'], /jdk\.tls\.namedGroups|setNamedGroups\s*\(/,
    { algo: 'TLS named groups', use: 'tls', status: 'vulnerable', conf: 'medium', ref: 'tls-and-infra.md' }),

  // ───────────────────────── .NET ─────────────────────────
  r('cs.asymmetric', ['cs'], /\b(RSA\.Create|new\s+RSACryptoServiceProvider|new\s+RSACng|ECDsa\.Create|new\s+ECDsaCng|ECDiffieHellman\.Create|DSA\.Create)\s*\(/,
    { algo: (m) => (m[1].includes('ECDiffie') ? 'ECDH' : m[1].includes('ECDsa') ? 'ECDSA' : m[1].includes('DSA') ? 'DSA' : 'RSA'),
      use: (m) => (m[1].includes('ECDiffie') ? 'key-exchange' : 'signature'), status: 'vulnerable', ref: 'languages/dotnet.md' }),
  r('cs.rsa-encrypt', ['cs'], /\bRSAEncryptionPadding\.\w+|\.Encrypt\([^)]*RSAEncryptionPadding/,
    { algo: 'RSA', use: 'encryption', status: 'vulnerable', ref: 'languages/dotnet.md' }),

  // ───────────────────────── Ruby ─────────────────────────
  r('rb.openssl-pkey', ['rb'], /OpenSSL::PKey::(RSA|EC|DSA|DH)\b|OpenSSL::PKey\.generate_key\(\s*["'](RSA|EC|ED25519|X25519|ED448|X448)["']/,
    { algo: (m) => m[1] || m[2], use: (m) => (/DH|X25519|X448/.test(m[1] || m[2]) ? 'key-exchange' : 'signature'), status: 'vulnerable', ref: 'languages/other.md' }),
  r('rb.nacl', ['rb'], /\bRbNaCl::(SigningKey|PrivateKey|Box|SimpleBox)\b|\bEd25519::SigningKey\b/,
    { algo: 'Ed25519/X25519', use: (m) => (/Sign/.test(m[0]) ? 'signature' : 'encryption'), status: 'vulnerable', ref: 'languages/other.md' }),

  // ───────────────────────── PHP ─────────────────────────
  r('php.openssl', ['php'], /\b(openssl_pkey_new|openssl_public_encrypt|openssl_private_decrypt|openssl_sign|openssl_verify|openssl_seal)\s*\(|OPENSSL_KEYTYPE_(RSA|EC|DSA|DH)/,
    { algo: (m) => (m[2] || 'RSA/EC'), use: (m) => (/encrypt|decrypt|seal/.test(m[0]) ? 'encryption' : 'signature'), status: 'vulnerable', ref: 'languages/other.md' }),
  r('php.sodium', ['php'], /\bsodium_crypto_(sign|box|kx|scalarmult)\w*\s*\(/,
    { algo: (m) => (m[1] === 'sign' ? 'Ed25519' : 'X25519'), use: (m) => (m[1] === 'sign' ? 'signature' : m[1] === 'box' ? 'encryption' : 'key-exchange'), status: 'vulnerable', ref: 'languages/other.md' }),
  r('php.phpseclib', ['php'], /phpseclib3?\\Crypt\\(RSA|EC|DSA|DH)\b/,
    { algo: (m) => m[1], use: (m) => (m[1] === 'DH' ? 'key-exchange' : 'signature'), status: 'vulnerable', ref: 'languages/other.md' }),

  // ───────────────────────── Swift (Apple) ─────────────────────────
  r('swift.cryptokit', ['swift'], /\b(P256|P384|P521|Curve25519)\.(Signing|KeyAgreement)\b/,
    { algo: (m) => (m[1] === 'Curve25519' ? (m[2] === 'Signing' ? 'Ed25519' : 'X25519') : `${m[1]} ${m[2] === 'Signing' ? 'ECDSA' : 'ECDH'}`),
      use: (m) => (m[2] === 'Signing' ? 'signature' : 'key-exchange'), status: 'vulnerable', ref: 'languages/swift.md' }),
  r('swift.hpke-classic', ['swift'], /HPKE\.Ciphersuite\.(P256|P384|P521|Curve25519)_\w+/,
    { algo: (m) => `HPKE ${m[1]}`, use: 'encryption', status: 'vulnerable', ref: 'languages/swift.md' }),
  r('swift.security', ['swift', 'c'], /\bkSecAttrKeyType(RSA|ECSECPrimeRandom|EC)\b|\bSecKeyCreate(EncryptedData|Signature)\b/,
    { algo: (m) => (m[1] === 'RSA' ? 'RSA' : m[1] ? 'ECDSA P-256 (Secure Enclave)' : 'RSA/EC (depends on the key)'),
      use: (m) => (/Encrypted/.test(m[0]) ? 'encryption' : 'signature'), status: 'vulnerable', ref: 'languages/swift.md' }),

  // ───────────────────────── Dart / Flutter ─────────────────────────
  r('dart.pointycastle', ['dart'], /\b(RSAKeyGenerator|RSAEngine|OAEPEncoding|PKCS1Encoding|RSASigner|ECDSASigner|ECKeyGenerator|ECDHBasicAgreement|ECCurve_(secp256k1|secp256r1|secp384r1|prime256v1))\b|\bSigner\(\s*['"][^'"]*\/(RSA|ECDSA)['"]/,
    { algo: (m) => (/RSA|OAEP|PKCS1/.test(m[0]) ? 'RSA' : m[2] ? `EC ${m[2]}` : 'ECDSA/ECDH'),
      use: (m) => (/OAEP|PKCS1Encoding|RSAEngine/.test(m[0]) ? 'encryption' : /ECDH/.test(m[0]) ? 'key-exchange' : 'signature'),
      status: 'vulnerable', ref: 'languages/dart.md' }),
  r('dart.cryptography-pkg', ['dart'], /\b(Ed25519|X25519)\s*\(\s*\)|\b(Ecdsa|Ecdh)\.(p256|p384|p521)\b|\b(RsaPss|RsaSsaPkcs1v15)\s*\(/,
    { algo: (m) => m[1] || (m[2] ? `${m[2]} ${m[3]}` : m[4]), use: (m) => (m[1] === 'X25519' || m[2] === 'Ecdh' ? 'key-exchange' : 'signature'),
      status: 'vulnerable', ref: 'languages/dart.md' }),
  r('dart.rsa-pkgs', ['dart'], /\bRSA\.(encryptOAEP|encryptPKCS1v15|signPKCS1v15|signPSS|generate)\b|\bCryptoUtils\.(generateRSAKeyPair|generateEcKeyPair)\b|\bRSAKeyParser\b|\bEncrypter\(\s*RSA\(/,
    { algo: (m) => (/Ec/.test(m[0]) ? 'ECDSA' : 'RSA'), use: (m) => (/encrypt|Encrypter/.test(m[0]) ? 'encryption' : 'signature'), status: 'vulnerable', ref: 'languages/dart.md' }),

  // ───────────────────────── C / C++ / Objective-C (OpenSSL, libsodium) ─────────────────────────
  r('c.openssl-rsa', ['c'], /\b(RSA_generate_key(_ex)?|RSA_public_encrypt|RSA_private_decrypt|RSA_sign|RSA_verify|EVP_PKEY_RSA)\b/,
    { algo: 'RSA', use: (m) => (/crypt/.test(m[1]) ? 'encryption' : 'signature'), status: 'vulnerable', ref: 'languages/c.md' }),
  r('c.openssl-ec', ['c'], /\b(EC_KEY_new_by_curve_name|ECDSA_sign|ECDSA_do_sign|ECDH_compute_key|EVP_PKEY_EC|EVP_PKEY_ED25519|EVP_PKEY_X25519|EVP_PKEY_ED448|EVP_PKEY_X448|NID_X9_62_prime256v1|NID_secp256k1|NID_secp384r1)\b/,
    { algo: (m) => m[1], use: (m) => (/ECDH|X25519|X448/.test(m[1]) ? 'key-exchange' : 'signature'), status: 'vulnerable', ref: 'languages/c.md' }),
  r('c.openssl-dh', ['c'], /\b(DH_generate_key|DH_compute_key|EVP_PKEY_DH|DH_new)\b/, { algo: 'Diffie-Hellman', use: 'key-exchange', status: 'vulnerable', ref: 'languages/c.md' }),
  r('c.openssl-name', ['c'], /EVP_PKEY_(?:CTX_new_from_name|Q_keygen)\s*\([^"]*"(RSA|EC|ED25519|X25519|ED448|X448|DH|DSA)"/,
    { ...fromCapture(1, 'signature'), ref: 'languages/c.md' }),
  r('c.tls-groups', ['c'], /\bSSL_(CTX_)?set1_(groups|curves)(_list)?\s*\(/,
    { algo: 'TLS key exchange groups', use: 'tls', status: 'vulnerable', conf: 'medium', ref: 'tls-and-infra.md' }),
  r('c.libsodium', ['c'], /\bcrypto_(sign|box|kx|scalarmult)(_\w+)?\s*\(/,
    { algo: (m) => (m[1] === 'sign' ? 'Ed25519' : 'X25519'), use: (m) => (m[1] === 'sign' ? 'signature' : m[1] === 'box' ? 'encryption' : 'key-exchange'), status: 'vulnerable', ref: 'languages/c.md' }),

  // ───────────────────────── Blockchain: account and transaction keys ─────────────────────────
  // These are protocol decisions: an app can't move them to post-quantum on its own.
  // See references/blockchain.md.
  r('chain.evm.js', ['js'], /\bnew\s+(?:ethers\.)?Wallet\s*\(|\bWallet\.(createRandom|fromPhrase|fromMnemonic|fromEncryptedJson)\b|\bprivateKeyToAccount\s*\(|\bmnemonicToAccount\s*\(|\bhdKeyToAccount\s*\(|\bweb3\.eth\.accounts\.(create|sign|privateKeyToAccount|signTransaction)\b|\bnew\s+SigningKey\s*\(/,
    { algo: (m, line) => (/xrpl\./.test(line) ? 'secp256k1/Ed25519 (XRP Ledger account)' : 'ECDSA secp256k1 (EVM account)'),
      use: 'chain', chain: (m, line) => (/xrpl\./.test(line) ? 'xrpl' : 'evm'), status: 'vulnerable', ref: 'blockchain.md' }),
  r('chain.evm.sign-js', ['js'], /\.(signMessage|signTypedData|_signTypedData|signTransaction)\s*\(|\b(verifyMessage|verifyTypedData|recoverAddress|recoverMessageAddress|recoverTypedDataAddress)\s*\(/,
    { algo: 'ECDSA secp256k1 (EVM signature)', use: 'chain', chain: 'evm', status: 'vulnerable', conf: 'medium', ref: 'blockchain.md' }),
  r('chain.solana', ['js', 'rs', 'py', 'dart'], /\bKeypair\.(generate|fromSecretKey|fromSeed)\b|\bKeypair::new\s*\(\)|\bsolana_sdk::signature\b|\bfrom solders\.keypair\b|\bEd25519HDKeyPair\b|\bnacl\.sign\.detached\b/,
    { algo: 'Ed25519 (Solana account)', use: 'chain', chain: 'solana', status: 'vulnerable', ref: 'blockchain.md' }),
  r('chain.sui-aptos', ['js', 'rs', 'py'], /\b(Ed25519|Secp256k1|Secp256r1)Keypair\b|\bEd25519PrivateKey\b|\bAccount\.generate\s*\(/,
    { algo: (m) => `${m[1] || 'Ed25519'} (Sui/Aptos account)`, use: 'chain', chain: 'move', status: 'vulnerable', conf: 'medium', ref: 'blockchain.md' }),
  r('chain.bitcoin', ['js', 'py', 'go', 'rs'], /\bECPair(Factory)?\b|\bbitcoin\.payments\.(p2pkh|p2wpkh|p2tr|p2sh|p2pk)\b|\bbtcec\.|\bbitcoin::secp256k1\b|\bbitcoinlib\b|\bBIP32Factory\b/,
    { algo: 'ECDSA/Schnorr secp256k1 (Bitcoin)', use: 'chain', chain: 'bitcoin', status: 'vulnerable', ref: 'blockchain.md' }),
  r('chain.cosmos-polkadot', ['js', 'rs', 'go'], /\bDirectSecp256k1(HdWallet|Wallet)\b|\bSecp256k1HdWallet\b|\bnew\s+Keyring\s*\(|\bsr25519\w*|\bsp_core::(sr25519|ed25519|ecdsa)\b/,
    { algo: (m) => (/sr25519/.test(m[0]) ? 'sr25519 (Polkadot)' : /Keyring|sp_core/.test(m[0]) ? 'sr25519/ed25519 (Polkadot)' : 'ECDSA secp256k1 (Cosmos)'),
      use: 'chain', chain: (m) => (/Secp256k1/.test(m[0]) ? 'cosmos' : 'polkadot'), status: 'vulnerable', ref: 'blockchain.md' }),
  r('chain.near', ['js'], /\bKeyPair\.(fromRandom|fromString)\b|\bKeyPairEd25519\b/,
    { algo: 'Ed25519 (NEAR account)', use: 'chain', chain: 'near', status: 'vulnerable', conf: 'medium', ref: 'blockchain.md' }),
  r('chain.evm.py', ['py'], /\bAccount\.(create|from_key|from_mnemonic|sign_message|sign_transaction|recover_message)\b|\bw3\.eth\.account\.\w+|\bfrom eth_account\b|\bcoincurve\.PrivateKey\b/,
    { algo: 'ECDSA secp256k1 (EVM account)', use: 'chain', chain: 'evm', status: 'vulnerable', ref: 'blockchain.md' }),
  r('chain.evm.go', ['go'], /\bcrypto\.(HexToECDSA|Ecrecover|SigToPub|PubkeyToAddress|VerifySignature)\s*\(|go-ethereum\/crypto\b/,
    { algo: 'ECDSA secp256k1 (EVM account)', use: 'chain', chain: 'evm', status: 'vulnerable', ref: 'blockchain.md' }),
  r('chain.evm.rs', ['rs'], /\b(LocalWallet|PrivateKeySigner|LocalSigner)\b|\balloy::signers\b|\bethers::signers\b/,
    { algo: 'ECDSA secp256k1 (EVM account)', use: 'chain', chain: 'evm', status: 'vulnerable', ref: 'blockchain.md' }),
  r('chain.evm.jvm', ['java'], /\bCredentials\.create\s*\(|\bECKeyPair\.create\b|\bKeys\.createEcKeyPair\b|\bSign\.(signMessage|signPrefixedMessage|signedMessageToKey)\b/,
    { algo: 'ECDSA secp256k1 (EVM account, web3j)', use: 'chain', chain: 'evm', status: 'vulnerable', ref: 'blockchain.md' }),
  r('chain.evm.dotnet', ['cs'], /\bnew\s+EthECKey\s*\(|\bEthereumMessageSigner\b|\bnew\s+Account\s*\(\s*privateKey/,
    { algo: 'ECDSA secp256k1 (EVM account, Nethereum)', use: 'chain', chain: 'evm', status: 'vulnerable', ref: 'blockchain.md' }),
  r('chain.evm.dart', ['dart'], /\bEthPrivateKey(\.fromHex|\.createRandom)?\s*\(|\bsignPersonalMessage(ToUint8List)?\s*\(|\bsignToUint8List\s*\(|\bsignTransaction\s*\(/,
    { algo: 'ECDSA secp256k1 (EVM account, web3dart)', use: 'chain', chain: 'evm', status: 'vulnerable', ref: 'blockchain.md' }),
  r('chain.hd-wallet', ['js', 'py', 'dart', 'go', 'rs'], /\b(HDNodeWallet|HDKey\.fromMasterSeed|bip32\.fromSeed|BIP32\.fromSeed|derivePath|mnemonicToSeed(Sync)?|Bip44|ExtendedKey)\b/,
    { algo: 'HD wallet derivation (secp256k1/Ed25519)', use: 'chain', chain: 'any', status: 'vulnerable', conf: 'low', ref: 'blockchain.md',
      hint: 'BIP-32 derivation is elliptic-curve maths. Seeds and mnemonics themselves are fine; the keys derived from them are not.' }),
  r('chain.sol.ecrecover', ['sol'], /\becrecover\s*\(|\bECDSA\.(recover|tryRecover)\s*\(/,
    { algo: 'ECDSA secp256k1 (on-chain verification)', use: 'chain', chain: 'evm', status: 'vulnerable', ref: 'blockchain.md',
      hint: 'Hard-coded ecrecover locks this contract to ECDSA. Accepting ERC-1271 signatures as well lets post-quantum smart accounts use it.' }),
  r('chain.sol.p256', ['sol'], /\bP256\.verify\w*\s*\(|\bP256Verifier\b|\bWebAuthn\.verify\b|address\(0x100\)|\bp256_?verify\w*\s*\(|\bsecp256r1\b|staticcall\(\s*gas\(\)\s*,\s*0x0*100\b/i,
    { algo: 'ECDSA P-256 (passkey verification on-chain)', use: 'chain', chain: 'evm', status: 'vulnerable', ref: 'blockchain.md' }),
  r('chain.evm.eip7702', ['sol', 'js'], /\b0xef0100\b|\bisThisDelegatedAccount\b|\bauthorizationList\b|\bsignAuthorization\s*\(|\.authorize\s*\(\s*\{/,
    { algo: 'EIP-7702 delegation (secp256k1 EOA)', use: 'chain', chain: 'evm', status: 'vulnerable', conf: 'medium', ref: 'blockchain.md',
      hint: 'A delegated EOA is still controlled by its ECDSA key: delegating to a smart account does not make it post-quantum.' }),
  r('chain.evm.deployer', ['js', 'config'], /\baccounts\s*[:=]\s*\[\s*[\w.]*(PK|PRIVATE_KEY|DEPLOYER\w*)\b|\baccounts\s*[:=]\s*\{\s*mnemonic\b|\bsignedTx\b|\bgetSingletonFactoryInfo\b/i,
    { algo: 'EVM deployer key (secp256k1)', use: 'chain', chain: 'evm', status: 'vulnerable', conf: 'medium', ref: 'blockchain.md',
      hint: 'Deployments and deterministic addresses rest on one secp256k1 key: keep it off the repo and plan how ownership moves.' }),
  r('key.mnemonic', ALL_CODE.concat('config'), /mnemonic\w*\s*[:=]\s*["'`](?:[a-z]+ ){11,23}[a-z]+["'`]/i,
    { algo: 'BIP-39 mnemonic (secp256k1/Ed25519 keys)', use: 'chain', chain: 'any', status: 'vulnerable', secret: true, ref: 'blockchain.md',
      hint: 'A seed phrase in the repository: if it is not a public test phrase, treat the keys as exposed. Never on a live network.' }),
  r('chain.sol.bls', ['sol', 'go', 'rs', 'js'], /\bBLS12_?381\w*|\bblst::|\bbls12_381\b|\bherumi\b/i,
    { algo: 'BLS12-381 (pairing signatures)', use: 'chain', chain: 'any', status: 'vulnerable', conf: 'medium', ref: 'blockchain.md' }),
  r('chain.agile.erc1271', ['sol'], /\bisValidSignature(Now)?\s*\(|\bisValidSignature\.selector\b|\bEIP1271_MAGIC_VALUE\b|\b0x1626ba7e\b|\bvalidateUserOp\s*\(|\bIERC1271\b|\bIAccount\b|\bSignatureChecker\./,
    { algo: 'ERC-1271 / ERC-4337 signature validation', use: 'agility', chain: 'evm', status: 'safe', ref: 'blockchain.md',
      hint: 'Good: this lets the signing scheme change without changing this contract.' }),
  r('chain.move.verify', ['move'], /\b(ed25519|secp256k1|ecdsa_k1|ecdsa_r1|bls12381)::\w*verify\w*/,
    { algo: (m) => `${m[1]} (Move on-chain verification)`, use: 'chain', chain: 'move', status: 'vulnerable', ref: 'blockchain.md' }),

  // ───────────────────────── JWT / JOSE / COSE (any language, and config) ─────────────────────────
  r('jwt.alg', ALL_CODE.concat('config'), /['"`](RS256|RS384|RS512|PS256|PS384|PS512|ES256|ES256K|ES384|ES512|EdDSA|Ed25519)['"`]/,
    { algo: (m) => m[1], use: 'jwt', status: 'vulnerable', conf: 'medium', ref: 'jwt-and-pki.md' }),
  r('jwt.alg-enum', ['java', 'cs', 'go', 'py', 'swift', 'dart', 'rs'],
    /\b(SignatureAlgorithm|SecurityAlgorithms|JWSAlgorithm|Algorithm|jwt\.SigningMethod|SigningMethod|JWTAlgorithm)\.(RS256|RS384|RS512|PS256|PS384|PS512|ES256|ES256K|ES384|ES512|EdDSA|RsaSha256|RsaSha384|RsaSha512|EcdsaSha256|EcdsaSha384|EcdsaSha512|RSA256|RSA384|RSA512|ECDSA256|ECDSA384|ECDSA512|ES256K)\b/,
    { algo: (m) => m[2], use: 'jwt', status: 'vulnerable', ref: 'jwt-and-pki.md' }),
  r('jwt.hmac', ALL_CODE.concat('config'), /['"`](HS256|HS384|HS512)['"`]|\bjose\.(HS256|HS384|HS512)\b/,
    { algo: (m) => `${m[1] || m[2]} (HMAC)`, use: 'jwt', status: 'safe', conf: 'medium', ref: 'jwt-and-pki.md',
      hint: 'HMAC JWTs are symmetric: not at risk from a quantum computer (keep the secret 256 bits or longer).' }),
  r('jwt.go-jose', ['go'], /\bjose\.(RS256|RS384|RS512|PS256|PS384|PS512|ES256|ES384|ES512|EdDSA|ECDH_ES\w*|RSA_OAEP\w*|RSA1_5)\b/,
    { algo: (m) => m[1], use: (m) => (/ECDH|RSA_OAEP|RSA1_5/.test(m[1]) ? 'encryption' : 'jwt'), status: 'vulnerable', ref: 'jwt-and-pki.md' }),
  r('jwt.jwe-alg', ALL_CODE.concat('config'), /['"`](ECDH-ES(?:\+A(?:128|192|256)KW)?|RSA-OAEP(?:-256|-384|-512)?|RSA1_5)['"`]/,
    { algo: (m) => m[1], use: 'encryption', status: 'vulnerable', ref: 'jwt-and-pki.md',
      hint: 'JWE key management with RSA or ECDH: tokens recorded today can be decrypted later.' }),

  // ───────────────────────── Infrastructure and configuration ─────────────────────────
  r('cfg.traefik-tls', ['config'], /\btls\.certresolver\s*[=:]|\bcertificatesresolvers\.[\w-]+\.acme\b|^\s*certResolver\s*:|\bcurvePreferences\s*[:=]/i,
    { algo: (m) => (/curve/i.test(m[0]) ? 'TLS key exchange groups' : 'ACME certificate (RSA-4096 by default in Traefik)'),
      use: (m) => (/curve/i.test(m[0]) ? 'tls' : 'certificate'), status: 'vulnerable', conf: 'medium', ref: 'tls-and-infra.md',
      hint: 'TLS ends at Traefik here. Traefik v3.4 and later are built on Go 1.24, so they offer X25519MLKEM768 unless curvePreferences is set: check the image tag. The certificate is classical either way.' }),
  r('cfg.acme-keytype', ['config'], /\b(keyType|key_type|key-type)\s*[=:]\s*["']?(RSA\d*|EC\d+|P-?\d{3}|ec-?\d+|rsa\d*)\b/,
    { algo: (m) => m[2], use: 'certificate', status: 'vulnerable', conf: 'medium', ref: 'tls-and-infra.md' }),
  r('cfg.nginx-curve', ['config'], /^\s*ssl_ecdh_curve\s+([^;]+);/,
    { algo: (m) => m[1].trim(), use: 'tls', status: (m) => (/MLKEM/i.test(m[1]) ? 'safe' : 'vulnerable'), ref: 'tls-and-infra.md' }),
  r('cfg.openssl-groups', ['config'], /^\s*(Groups|Curves|SSLOpenSSLConfCmd\s+(?:Groups|Curves)|ssl-default-bind-curves|ssl-default-server-curves|curves)\s*[= ]\s*([^\s#;]+)/,
    { algo: (m) => m[2], use: 'tls', status: (m) => (/MLKEM/i.test(m[2]) ? 'safe' : 'vulnerable'), conf: 'medium', ref: 'tls-and-infra.md' }),
  r('cfg.ssh-algorithms', ['config'], /^\s*(KexAlgorithms|HostKeyAlgorithms|PubkeyAcceptedAlgorithms|PubkeyAcceptedKeyTypes|HostbasedAcceptedAlgorithms)\s+(\S+)/,
    { algo: (m) => `${m[1]} ${m[2]}`, use: (m) => (m[1] === 'KexAlgorithms' ? 'ssh' : 'signature'), status: (m) => (m[1] === 'KexAlgorithms' && /mlkem|sntrup/.test(m[2]) ? 'safe' : 'vulnerable'), ref: 'tls-and-infra.md' }),
  // IPsec / IKEv2: strongSwan (swanctl.conf, ipsec.conf) and Libreswan proposals. Only lines that name a key exchange.
  r('cfg.ipsec-proposals', ['config'], /^\s*(proposals|esp_proposals|ike|esp|phase2alg)\s*=\s*(\S*(?:modp|ecp|curve25519|x25519|x448|dh\d|mlkem)\S*)/i,
    { algo: (m) => `IPsec ${m[1]} ${m[2]}`, use: 'key-exchange', status: (m) => (/mlkem/i.test(m[2]) ? 'safe' : 'vulnerable'), ref: 'tls-and-infra.md',
      hint: 'IKEv2 can add ML-KEM to the classical exchange (RFC 9370): in strongSwan 6.0+, for example x25519-ke1_mlkem768. Both peers must support it.' }),
  // Cloud VPN tunnels: AWS, Azure and Google Cloud take classical Diffie-Hellman group numbers.
  r('cfg.vpn-dh-groups', ['config'], /^\s*(tunnel[12]_phase[12]_dh_group_numbers|dh_group|pfs_group|ike_dh_group)\s*=\s*(\S.*)$/,
    { algo: (m) => `VPN ${m[1]} ${m[2].trim()}`, use: 'key-exchange', status: 'vulnerable', conf: 'medium', ref: 'tls-and-infra.md',
      hint: 'A site-to-site VPN tunnel with classical Diffie-Hellman: traffic recorded today can be decrypted later. Check whether the provider offers ML-KEM for the tunnel.' }),
  // WireGuard: Curve25519 key exchange. A PresharedKey mixes in a symmetric secret, which a quantum computer does not break.
  r('cfg.wireguard', ['config'], /^\s*(PrivateKey|PresharedKey)\s*=\s*\S/,
    { algo: (m) => (m[1] === 'PresharedKey' ? 'WireGuard pre-shared key (symmetric)' : 'WireGuard (Curve25519)'),
      use: (m) => (m[1] === 'PresharedKey' ? 'agility' : 'key-exchange'), status: (m) => (m[1] === 'PresharedKey' ? 'safe' : 'vulnerable'),
      secret: true, ref: 'tls-and-infra.md',
      hint: 'WireGuard has no standard post-quantum mode. A PresharedKey on each peer protects recorded traffic, if the pre-shared keys are themselves distributed safely.' }),
  r('cfg.tf-tls-key', ['config'], /^\s*(algorithm|key_algorithm|private_key_algorithm)\s*=\s*"(RSA[_0-9]*|ECDSA|ED25519|EC_\w+|EC)"/,
    { algo: (m) => m[2], use: 'certificate', status: 'vulnerable', ref: 'tls-and-infra.md' }),
  r('cfg.kms-key-spec', ['config'], /\b(customer_master_key_spec|key_spec|KeySpec|keySpec)\b\s*[=:]\s*["']?(RSA_\d+|ECC_\w+|EC_SIGN_\w+|RSA_SIGN_\w+|RSA_DECRYPT_\w+)/,
    { algo: (m) => m[2], use: (m) => (/DECRYPT|ENCRYPT/.test(m[2]) ? 'encryption' : 'signature'), status: 'vulnerable', ref: 'tls-and-infra.md' }),
  r('cfg.cert-manager', ['config'], /^\s*algorithm\s*:\s*(RSA|ECDSA|Ed25519)\b/,
    { algo: (m) => m[1], use: 'certificate', status: 'vulnerable', conf: 'medium', ref: 'tls-and-infra.md' }),
  r('cfg.ssh-keygen', ['config'], /\bssh-keygen\b[^\n]*-t\s+(rsa|ecdsa|ed25519|dsa)\b/,
    { algo: (m) => `SSH ${m[1].toUpperCase()} key`, use: 'signature', status: 'vulnerable', ref: 'tls-and-infra.md' }),
  r('cfg.openssl-cli', ['config'], /\bopenssl\s+(genrsa|ecparam|req\b[^\n]*-newkey\s+(rsa|ec)|genpkey[^\n]*-algorithm\s+(RSA|EC|ED25519|X25519))/i,
    { algo: (m) => (m[2] || m[3] || (m[1].startsWith('genrsa') ? 'RSA' : 'EC')).toUpperCase(), use: 'certificate', status: 'vulnerable', ref: 'tls-and-infra.md' }),
  r('cfg.cosign', ['config'], /\bcosign\b[^\n]*\bsign(-blob)?\b|\bsigstore\/cosign-installer\b/,
    { algo: 'Sigstore cosign (ECDSA P-256)', use: 'signature', status: 'vulnerable', conf: 'medium', ref: 'jwt-and-pki.md',
      hint: 'Release signatures: verifiers must check them for years, so they are long-lived. Follow Sigstore for ML-DSA support.' }),
  r('cfg.gpg', ['config'], /\bgpg\b[^\n]*--(quick-gen-key|full-generate-key|gen-key)\b/,
    { algo: 'OpenPGP (RSA/ECC)', use: 'signature', status: 'vulnerable', conf: 'medium', ref: 'tls-and-infra.md' }),

  // ───────────────────────── Weak symmetric and hashes (Grover, or broken already) ─────────────────────────
  r('sym.aes128', ALL_CODE.concat('config'), /\b(aes[-_]?128[-_]?(gcm|cbc|ctr|ccm)?|AES_128_\w+|AES128)\b/i,
    { algo: 'AES-128', use: 'symmetric', status: 'weak', conf: 'medium', ref: 'algorithms.md',
      hint: 'Grover halves AES-128 to about 64-bit strength in theory; AES-256 is the conservative choice for data that must stay secret for decades. Low urgency.' }),
  r('sym.legacy', ALL_CODE, /['"`](DESede[^'"`]*|TripleDES|3DES|des-ede3[-\w]*|RC4|rc4|bf-cbc|Blowfish[^'"`]*)['"`]|\b(TripleDES|DES_ede3_\w+|EVP_rc4|EVP_des_ede3\w*|EVP_bf_\w+|EncryptionAlgorithmDES\w*|des\.NewCipher|des\.NewTripleDESCipher)\b/,
    { algo: (m) => m[1] || m[2], use: 'symmetric', status: 'weak', ref: 'algorithms.md', hint: 'Already weak without a quantum computer.' }),
  r('hash.legacy', ALL_CODE, /\b(createHash|MessageDigest\.getInstance|hashlib\.new|Hash\.new|digest)\s*\(\s*['"](md5|sha1|SHA-1|MD5|SHA1)['"]|\bhashlib\.(md5|sha1)\s*\(|\b(md5|sha1)\.(New|Sum)\s*\(/,
    { algo: (m) => (m[2] || m[3] || m[4]).toUpperCase(), use: 'hash', status: 'weak', conf: 'medium', ref: 'algorithms.md',
      hint: 'Not a quantum problem: MD5 and SHA-1 are broken today. Fine for non-security checksums.' }),
];

// Key material in PEM/OpenSSH form, found anywhere (keys, certs, and inline in code or config).
export const PEM_RE = /-----BEGIN ((?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY|CERTIFICATE|PUBLIC KEY|RSA PUBLIC KEY|CERTIFICATE REQUEST)-----/;
export const SSH_PUBKEY_RE = /\b(ssh-rsa|ssh-dss|ssh-ed25519|ecdsa-sha2-nistp(?:256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com) AAAA[0-9A-Za-z+/]{20,}/;

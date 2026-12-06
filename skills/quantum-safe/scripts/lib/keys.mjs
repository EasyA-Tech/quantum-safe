// Finds key material (PEM blocks, OpenSSH keys, SSH public keys) and works out its algorithm
// with Node's own parsers. Never prints key contents: only type, size, curve and dates.

import { X509Certificate, createPublicKey, createPrivateKey } from 'node:crypto';
import { SSH_PUBKEY_RE } from './rules.mjs';

const PEM_BLOCK_RE = /-----BEGIN ([A-Z0-9 ]+)-----([\s\S]*?)-----END \1-----/g;

const QUANTUM_SAFE_KEY = /^(ml-dsa|ml-kem|slh-dsa)/i;

function describeKeyObject(key) {
  const type = key.asymmetricKeyType ?? 'unknown';
  const d = key.asymmetricKeyDetails ?? {};
  const size = d.modulusLength ? ` ${d.modulusLength}` : d.namedCurve ? ` ${d.namedCurve}` : '';
  return { algo: `${type.toUpperCase()}${size}`, safe: QUANTUM_SAFE_KEY.test(type) };
}

function sshKeyType(prefix) {
  if (prefix.includes('rsa')) return 'SSH RSA';
  if (prefix.includes('dss')) return 'SSH DSA';
  if (prefix.includes('ed25519')) return 'SSH Ed25519';
  return `SSH ECDSA ${prefix.replace(/.*nistp/, 'P-').replace(/@.*/, '')}`;
}

// Reads the key type out of an "openssh-key-v1" private key without decrypting it.
function openSshPrivateKeyType(b64) {
  try {
    const buf = Buffer.from(b64.replace(/\s+/g, ''), 'base64');
    const magic = 'openssh-key-v1\0';
    if (buf.subarray(0, magic.length).toString('latin1') !== magic) return null;
    let o = magic.length;
    const str = () => {
      const len = buf.readUInt32BE(o);
      const v = buf.subarray(o + 4, o + 4 + len);
      o += 4 + len;
      return v;
    };
    const cipher = str().toString();
    str(); // kdf name
    str(); // kdf options
    o += 4; // number of keys
    const pub = str();
    const typeLen = pub.readUInt32BE(0);
    return { type: pub.subarray(4, 4 + typeLen).toString(), encrypted: cipher !== 'none' };
  } catch {
    return null;
  }
}

function lineAt(text, index) {
  let line = 1;
  for (let i = 0; i < index; i++) if (text.charCodeAt(i) === 10) line++;
  return line;
}

// Returns findings for every piece of key material in `text`.
export function findKeyMaterial(text) {
  const out = [];
  if (!text.includes('-----BEGIN') && !/(ssh-|ecdsa-sha2-)/.test(text)) return out;

  for (const m of text.matchAll(PEM_BLOCK_RE)) {
    const label = m[1];
    const pem = m[0];
    const line = lineAt(text, m.index);
    const f = { line, kind: label, algo: 'unknown', use: 'signature', status: 'vulnerable', secret: false, notes: [] };
    try {
      if (label === 'CERTIFICATE') {
        const cert = new X509Certificate(pem);
        const k = describeKeyObject(cert.publicKey);
        f.algo = k.algo;
        f.status = k.safe ? 'safe' : 'vulnerable';
        f.use = 'certificate';
        f.notes.push(`expires ${new Date(cert.validTo).toISOString().slice(0, 10)}`);
        if (cert.ca) f.notes.push('CA certificate');
        if (new Date(cert.validTo).getUTCFullYear() >= 2030 && !k.safe) f.notes.push('valid into the 2030s');
      } else if (label === 'PUBLIC KEY' || label === 'RSA PUBLIC KEY') {
        const k = describeKeyObject(createPublicKey(pem));
        f.algo = k.algo;
        f.status = k.safe ? 'safe' : 'vulnerable';
      } else if (label === 'CERTIFICATE REQUEST') {
        f.use = 'certificate';
        f.algo = 'certificate request (check its key)';
      } else if (label === 'OPENSSH PRIVATE KEY') {
        f.secret = true;
        const info = openSshPrivateKeyType(m[2]);
        f.algo = info ? sshKeyType(info.type) : 'OpenSSH key';
        if (info?.encrypted) f.notes.push('passphrase-protected');
      } else if (label === 'ENCRYPTED PRIVATE KEY') {
        f.secret = true;
        f.algo = 'encrypted private key (type unknown)';
        f.notes.push('passphrase-protected');
      } else if (label.endsWith('PRIVATE KEY')) {
        f.secret = true;
        try {
          const k = describeKeyObject(createPrivateKey(pem));
          f.algo = k.algo;
          f.status = k.safe ? 'safe' : 'vulnerable';
        } catch {
          f.algo = label.replace(' PRIVATE KEY', '') || 'private key';
        }
      } else {
        continue;
      }
    } catch {
      f.notes.push('could not be parsed');
    }
    if (f.secret) f.notes.push('private key committed to the repository');
    out.push(f);
  }

  const lines = text.split('\n');
  lines.forEach((l, i) => {
    const m = l.match(SSH_PUBKEY_RE);
    if (m) out.push({ line: i + 1, kind: 'SSH PUBLIC KEY', algo: sshKeyType(m[1]), use: 'signature', status: 'vulnerable', secret: false, notes: [] });
  });
  return out;
}

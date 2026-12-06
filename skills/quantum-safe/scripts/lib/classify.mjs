// How urgent a finding is. See references/priorities.md for the reasoning.
//
//   P1  Key exchange and encryption with a quantum-vulnerable algorithm, and post-quantum
//       switched off. Anything sent or stored today can be recorded now and decrypted later
//       ("harvest now, decrypt later"), so these have a deadline that has already started.
//   P2  Signatures, certificates and keys that live long or anchor trust (code signing,
//       firmware, CAs, keys committed to the repo). Forgery needs a quantum computer to exist
//       first, but the keys and verifiers have to be replaced long before.
//   P3  Short-lived signatures such as JWTs and session tokens. Rotate with the ecosystem.
//   P4  Symmetric and hash choices weakened by Grover, or already weak.
//   CHAIN  Blockchain account and transaction keys. Fixed by the chain's protocol, not the app:
//          an app's job is to be ready (see references/blockchain.md).
//   OK  Already post-quantum, or a seam that makes migration easier. Inventory only.

export const PRIORITIES = ['P1', 'P2', 'P3', 'P4', 'CHAIN', 'OK'];

export function priorityOf({ use, status }) {
  if (status === 'safe') return 'OK';
  if (status === 'pqc-disabled') return 'P1';
  if (status === 'weak') return 'P4';
  switch (use) {
    case 'key-exchange':
    case 'encryption':
    case 'tls':
    case 'ssh':
      return 'P1';
    case 'signature':
    case 'certificate':
      return 'P2';
    case 'jwt':
      return 'P3';
    case 'chain':
      return 'CHAIN';
    case 'pqc':
    case 'agility':
      return 'OK';
    default:
      return 'P2';
  }
}

export const PRIORITY_LABELS = {
  P1: 'Harvest now, decrypt later: key exchange and encryption',
  P2: 'Long-lived signatures, certificates and keys',
  P3: 'Short-lived signatures and tokens',
  P4: 'Weak symmetric ciphers and hashes',
  CHAIN: 'Blockchain keys (protocol-dependent)',
  OK: 'Already post-quantum, or ready for it',
};

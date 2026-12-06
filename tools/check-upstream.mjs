#!/usr/bin/env node
// Checks the upstream releases the skill's references depend on, and lists what changed
// since tools/upstream.json was last updated. A change is a prompt to re-read
// skills/quantum-safe/references/sources.md, not proof that anything in it is wrong.
//
//   node tools/check-upstream.mjs            print changes as Markdown (exit 0 either way)
//   node tools/check-upstream.mjs --update   also write the new values to tools/upstream.json
//
// GITHUB_TOKEN, if set, is used for GitHub's API (it rate-limits anonymous calls).

import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const FILE = fileURLToPath(new URL('./upstream.json', import.meta.url));

async function json(url) {
  const headers = { 'user-agent': 'quantum-safe-upstream-check', accept: 'application/json' };
  if (url.startsWith('https://api.github.com/') && process.env.GITHUB_TOKEN) headers.authorization = `Bearer ${process.env.GITHUB_TOKEN}`;
  const res = await fetch(url, { headers });
  if (!res.ok) throw new Error(`${res.status} ${url}`);
  return res.json();
}
const ghRelease = async (repo) => (await json(`https://api.github.com/repos/${repo}/releases/latest`)).tag_name;

// Each source: what it is, why the skill cares, and how to read its latest version.
const SOURCES = {
  node: { why: 'Hybrid TLS and ML-KEM/ML-DSA thresholds (24.5 / 22.20 / 24.7)', get: async () => (await json('https://nodejs.org/dist/index.json')).find((r) => !r.version.includes('-')).version },
  go: { why: 'crypto/mlkem, crypto/mldsa and TLS defaults (1.24 / 1.27)', get: async () => (await json('https://go.dev/dl/?mode=json'))[0].version },
  openssl: { why: 'ML-KEM/ML-DSA/SLH-DSA and default TLS groups (3.5+)', get: () => ghRelease('openssl/openssl') },
  jdk: { why: 'ML-KEM/ML-DSA (24) and hybrid TLS by default (27)', get: async () => String((await json('https://api.adoptium.net/v3/info/available_releases')).most_recent_feature_release) },
  dotnet: { why: 'MLKem / MLDsa / SlhDsa types (.NET 10)', get: async () => (await json('https://dotnetcli.blob.core.windows.net/dotnet/release-metadata/releases-index.json'))['releases-index'][0]['latest-release'] },
  'pyca-cryptography': { why: 'ML-KEM/ML-DSA (48) and ML-DSA in X.509 (49)', get: async () => (await json('https://pypi.org/pypi/cryptography/json')).info.version },
  rustls: { why: 'X25519MLKEM768 by default (0.23.27)', get: async () => (await json('https://crates.io/api/v1/crates/rustls')).crate.max_stable_version },
  bouncycastle: { why: 'ML-KEM/ML-DSA/SLH-DSA (1.79)', get: async () => (await json('https://search.maven.org/solrsearch/select?q=g:org.bouncycastle+AND+a:bcprov-jdk18on&rows=1&wt=json')).response.docs[0].latestVersion },
  'noble-post-quantum': { why: 'JavaScript ML-KEM/ML-DSA/SLH-DSA API used in the references', get: async () => (await json('https://registry.npmjs.org/@noble/post-quantum/latest')).version },
  openssh: { why: 'mlkem768x25519-sha256 default key exchange (10.0)', get: async () => (await json('https://api.github.com/repos/openssh/openssh-portable/tags?per_page=20')).map((t) => t.name).find((n) => /^V_\d+_\d+_P\d+$/.test(n)) },
  traefik: { why: 'Hybrid TLS from v3.4 (scanner runtime check)', get: () => ghRelease('traefik/traefik') },
  caddy: { why: 'Hybrid TLS from 2.10 (scanner runtime check)', get: () => ghRelease('caddyserver/caddy') },
};

// Facts that no API reports: listed in every issue for a person to check by hand.
const MANUAL = [
  'NIST: FIPS 206 (FN-DSA) and the HQC standard: https://csrc.nist.gov/projects/post-quantum-cryptography',
  'NIST IR 8547 transition dates: https://csrc.nist.gov/pubs/ir/8547/final',
  'CNSA 2.0 deadlines: https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF',
  'IETF: hybrid TLS, ML-KEM and ML-DSA in TLS/X.509 drafts that became RFCs: https://datatracker.ietf.org/wg/tls/documents/ and https://datatracker.ietf.org/wg/lamps/documents/',
  'Browsers and Apple platforms: default key exchange (Chrome, Firefox, Safari / URLSession)',
  'Cloud KMS and HSM post-quantum key specs (AWS, Google Cloud, Azure)',
  'Blockchain roadmaps in references/blockchain.md: Ethereum, Bitcoin BIPs, Solana, Sui, Aptos, Cosmos, Polkadot, NEAR, XRPL, Algorand',
];

const known = JSON.parse(readFileSync(FILE, 'utf8'));
const changes = [];
const errors = [];
const latest = {};
for (const [name, src] of Object.entries(SOURCES)) {
  try {
    latest[name] = String(await src.get());
    if (known.versions[name] !== latest[name]) changes.push(`- **${name}**: ${known.versions[name] ?? '(new)'} → ${latest[name]} — ${src.why}`);
  } catch (e) {
    errors.push(`- ${name}: could not check (${e.message})`);
  }
}

const out = [];
out.push(`Upstream check against \`tools/upstream.json\` (last updated ${known.checked}).`, '');
out.push(changes.length ? '## Changed\n' : 'No tracked release changed.\n');
if (changes.length) out.push(...changes, '', 'Re-read the matching rows of `skills/quantum-safe/references/sources.md` and the thresholds in `scripts/lib/deps.mjs`; then run `node tools/check-upstream.mjs --update` and commit.', '');
if (errors.length) out.push('## Not checked\n', ...errors, '');
out.push('## Check by hand\n', ...MANUAL.map((m) => `- [ ] ${m}`), '');
console.log(out.join('\n'));

if (process.argv.includes('--update')) {
  const today = new Date().toISOString().slice(0, 10);
  writeFileSync(FILE, `${JSON.stringify({ checked: today, versions: { ...known.versions, ...latest } }, null, 2)}\n`);
}
if (process.env.GITHUB_OUTPUT) writeFileSync(process.env.GITHUB_OUTPUT, `changed=${changes.length > 0}\n`, { flag: 'a' });

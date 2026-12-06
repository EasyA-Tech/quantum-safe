// Run with: node --test
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, mkdtempSync, writeFileSync, readdirSync, statSync, cpSync } from 'node:fs';
import { generateKeyPairSync } from 'node:crypto';
import { join, relative, sep } from 'node:path';
import { tmpdir } from 'node:os';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { scanRepo, compare } from '../skills/quantum-safe/scripts/lib/engine.mjs';
import { globMatcher } from '../skills/quantum-safe/scripts/lib/walk.mjs';
import { findKeyMaterial } from '../skills/quantum-safe/scripts/lib/keys.mjs';

const here = fileURLToPath(new URL('.', import.meta.url));
const FIXTURE = join(here, 'fixtures', 'sample');
// A copy of the fixture, plus a private key made now: no private key is committed to the repository.
const SAMPLE = mkdtempSync(join(tmpdir(), 'qs-sample-'));
cpSync(FIXTURE, SAMPLE, { recursive: true });
writeFileSync(join(SAMPLE, 'keys', 'test-only.key'),
  generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey.export({ type: 'pkcs8', format: 'pem' }));
const SCRIPTS = join(here, '..', 'skills', 'quantum-safe', 'scripts');
const scan = scanRepo(SAMPLE);

function* files(dir) {
  for (const e of readdirSync(dir)) {
    const p = join(dir, e);
    if (statSync(p).isDirectory()) yield* files(p);
    else yield p;
  }
}

// Every line with `expect: <priority|none>` in the fixtures.
function expectations() {
  const out = [];
  for (const p of files(SAMPLE)) {
    const rel = relative(SAMPLE, p).split(sep).join('/');
    readFileSync(p, 'utf8').split('\n').forEach((line, i) => {
      const m = line.match(/expect: (P1|P2|P3|P4|CHAIN|OK|none)\b/);
      if (m) out.push({ file: rel, line: i + 1, want: m[1] });
    });
  }
  return out;
}

test('every marked line gets the expected priority, and nothing else is reported in code', () => {
  const exp = expectations();
  assert.ok(exp.length > 20, 'fixtures should have plenty of markers');
  const problems = [];
  for (const e of exp) {
    const got = scan.findings.filter((f) => f.file === e.file && f.line === e.line).map((f) => f.priority);
    if (e.want === 'none') {
      if (got.length) problems.push(`${e.file}:${e.line} expected nothing, got ${got.join(',')}`);
    } else if (!got.includes(e.want)) {
      problems.push(`${e.file}:${e.line} expected ${e.want}, got ${got.join(',') || 'nothing'}`);
    }
  }
  // Precision: any finding on a line without a marker is unexpected (key files are checked below).
  const marked = new Set(exp.map((e) => `${e.file}:${e.line}`));
  for (const f of scan.findings) {
    if (f.file.startsWith('keys/')) continue;
    if (!marked.has(`${f.file}:${f.line}`)) problems.push(`unexpected ${f.priority} ${f.rule} at ${f.file}:${f.line}`);
  }
  assert.deepEqual(problems, []);
});

test('comments are reported with low confidence', () => {
  const f = scan.findings.find((x) => x.file === 'src/server.ts' && x.comment);
  assert.ok(f);
  assert.equal(f.confidence, 'low');
});

test('certificates, private keys and SSH keys are parsed, without their contents', () => {
  const cert = scan.findings.find((f) => f.rule === 'key.certificate');
  assert.equal(cert.algorithm, 'RSA 2048');
  assert.equal(cert.priority, 'P2');
  assert.ok(cert.notes.includes('valid into the 2030s'));
  const key = scan.findings.find((f) => f.rule === 'key.private-key');
  assert.equal(key.secret, true);
  assert.equal(key.algorithm, 'RSA 2048');
  assert.ok(!JSON.stringify(scan).includes('MII'), 'no base64 key material in the output');
  const ssh = scan.findings.find((f) => f.file === 'keys/authorized_keys');
  assert.equal(ssh.algorithm, 'SSH Ed25519');
  // The private key, the hardhat mnemonic and WireGuard's private and pre-shared keys.
  assert.equal(scan.summary.secretsInRepo, 4);
  const out = JSON.stringify(scan);
  assert.ok(!out.includes('placeholder-not-a-real-key'), 'no WireGuard key in the output');
  assert.ok(!out.includes('test test test'), 'no mnemonic in the output');
});

const hasMlDsa = (() => {
  try {
    execFileSync(process.execPath, ['-e', "require('crypto').generateKeyPairSync('ml-dsa-65')"], { stdio: 'ignore' });
    return true;
  } catch {
    return false;
  }
})();

test('post-quantum keys are reported as OK', { skip: !hasMlDsa && 'this Node has no ML-DSA (needs 24.6+ on OpenSSL 3.5+)' }, () => {
  const pem = execFileSync(process.execPath, ['-e', "const c=require('crypto');process.stdout.write(c.generateKeyPairSync('ml-dsa-65').publicKey.export({type:'spki',format:'pem'}))"]).toString();
  const [k] = findKeyMaterial(pem);
  assert.equal(k.status, 'safe');
  assert.match(k.algo, /ML-DSA-65/);
});

test('dependencies and runtime pins', () => {
  const names = scan.dependencies.map((d) => `${d.ecosystem}:${d.name}:${d.priority}`).sort();
  assert.deepEqual(names, [
    'go:github.com/golang-jwt/jwt/v5:P3',
    'npm:@noble/curves:P2',
    'npm:@noble/post-quantum:OK',
    'npm:elliptic:P2',
    'npm:ethers:CHAIN',
    'npm:jsonwebtoken:P3',
    'pypi:cryptography:P2',
  ]);
  // From package-lock.json: transitive packages are listed, and marked as not direct.
  const dep = (n) => scan.dependencies.find((d) => d.name === n);
  assert.equal(dep('elliptic').direct, false);
  assert.equal(dep('ethers').direct, true);
  assert.equal(dep('ethers').version, '6.13.4');
  const rt = scan.runtimes.map((r) => `${r.runtime}:${r.status}`).sort();
  assert.deepEqual(rt, ['Go:upgrade', 'Node.js:upgrade', 'Node.js:upgrade', 'Traefik:upgrade', 'nginx:check', 'pyca/cryptography:upgrade']);
});

test('ignore file and inline comments suppress findings, and keep them visible', () => {
  assert.equal(scan.suppressed.length, 2);
  assert.deepEqual(scan.suppressed.map((f) => f.reason).sort(), ['inline comment', 'retired with the v1 API']);
  assert.ok(!scan.findings.some((f) => f.file === 'src/legacy.ts'));
});

test('ids are stable when lines move, so a baseline comparison works', () => {
  const dir = mkdtempSync(join(tmpdir(), 'qs-'));
  writeFileSync(join(dir, 'a.js'), "const a = createECDH('prime256v1');\nconst b = publicEncrypt(k, d);\n");
  const before = scanRepo(dir);
  writeFileSync(join(dir, 'a.js'), "// moved down\n\nconst a = createECDH('prime256v1');\n");
  const after = scanRepo(dir);
  const diff = compare(before, after);
  assert.equal(diff.remaining.length, 1);
  assert.equal(diff.fixed.length, 1);
  assert.equal(diff.added.length, 0);
});

test('the CLI writes JSON, fails on request, and the reports render', () => {
  const dir = mkdtempSync(join(tmpdir(), 'qs-'));
  const out = join(dir, 'scan.json');
  execFileSync(process.execPath, [join(SCRIPTS, 'scan.mjs'), SAMPLE, '--json', out, '--quiet']);
  const json = JSON.parse(readFileSync(out, 'utf8'));
  assert.equal(json.tool, 'quantum-safe');
  assert.throws(() => execFileSync(process.execPath, [join(SCRIPTS, 'scan.mjs'), SAMPLE, '--no-json', '--quiet', '--fail-on', 'P1']), (e) => e.status === 1);
  const md = execFileSync(process.execPath, [join(SCRIPTS, 'report.mjs'), out]).toString();
  assert.match(md, /^# Post-quantum cryptography inventory/);
  assert.match(md, /## P1: /);
  const sarif = JSON.parse(execFileSync(process.execPath, [join(SCRIPTS, 'report.mjs'), out, '--format', 'sarif']).toString());
  assert.equal(sarif.version, '2.1.0');
  assert.ok(sarif.runs[0].results.length > 10);
  const cbom = JSON.parse(execFileSync(process.execPath, [join(SCRIPTS, 'report.mjs'), out, '--format', 'cbom']).toString());
  assert.equal(cbom.specVersion, '1.6');
  assert.ok(cbom.components.some((c) => c.type === 'cryptographic-asset'));
});

test('glob matcher', () => {
  assert.ok(globMatcher('src/**/*.ts')('src/a/b/c.ts'));
  assert.ok(globMatcher('src/**/*.ts')('src/c.ts'));
  assert.ok(!globMatcher('src/**/*.ts')('lib/c.ts'));
  assert.ok(globMatcher('docs/')('docs/x/y.md'));
  assert.ok(globMatcher('*.pem')('a/b/c.pem'));
  assert.ok(!globMatcher('src/*.ts')('src/a/b.ts'));
});

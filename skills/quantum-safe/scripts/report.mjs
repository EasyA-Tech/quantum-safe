#!/usr/bin/env node
// Turns a scan (scan.json) into a report.
//
//   node report.mjs <scan.json> [--format md|sarif|cbom] [--out <file>]
//
//   md     a Markdown inventory for people (default), grouped by priority
//   sarif  SARIF 2.1.0, for GitHub code scanning and other SARIF viewers
//   cbom   a CycloneDX 1.6 cryptography bill of materials
//
// The Markdown is the starting point for the audit report: SKILL.md says what the agent adds
// after triage (verdicts, data lifetimes, the plan).

import { readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { PRIORITIES, PRIORITY_LABELS } from './lib/classify.mjs';

const args = process.argv.slice(2);
const opt = (name, fallback) => {
  const i = args.indexOf(name);
  return i >= 0 ? args[i + 1] : fallback;
};
const input = args.find((a, i) => !a.startsWith('--') && !(i > 0 && args[i - 1].startsWith('--')));
if (!input) {
  console.error('usage: node report.mjs <scan.json> [--format md|sarif|cbom] [--out <file>]');
  process.exit(2);
}
const scan = JSON.parse(readFileSync(resolve(input), 'utf8'));
const format = opt('--format', 'md');

const esc = (s) => String(s ?? '').replace(/\|/g, '\\|').replace(/\n/g, ' ');
const code = (s) => '`' + String(s ?? '').replace(/`/g, "'") + '`';

function markdown() {
  const s = scan.summary;
  const out = [];
  out.push('# Post-quantum cryptography inventory', '');
  out.push(`Scanned ${s.files} files on ${scan.scannedAt.slice(0, 10)} with quantum-safe ${scan.version}. This is the raw inventory: every finding still needs a verdict (see "Triage" in SKILL.md).`, '');
  out.push('| Priority | Findings | In tests | What it means |', '| --- | ---: | ---: | --- |');
  for (const p of PRIORITIES) out.push(`| ${p} | ${s.byPriority[p]} | ${s.inTests[p]} | ${PRIORITY_LABELS[p]} |`);
  out.push('');
  if (s.secretsInRepo) out.push(`> **${s.secretsInRepo} private key(s) are committed to the repository.** That is a problem today, quantum or not: rotate them and remove them from history.`, '');
  if (scan.comparison) {
    const c = scan.comparison;
    out.push(`Compared with ${code(c.baseline)}: **${c.fixed} fixed**, ${c.added} new, ${c.remaining} remaining.`, '');
  }

  const algos = Object.entries(s.algorithms).sort((a, b) => b[1] - a[1]);
  if (algos.length) {
    out.push('## Algorithms in use', '', '| Algorithm | Findings |', '| --- | ---: |');
    for (const [a, n] of algos) out.push(`| ${esc(a)} | ${n} |`);
    out.push('');
  }

  if (scan.runtimes?.length) {
    out.push('## Runtimes and libraries', '', 'Often the cheapest fix: upgrading turns on hybrid post-quantum TLS with no code change.', '');
    out.push('| Status | Runtime | Version | File | Note |', '| --- | --- | --- | --- | --- |');
    for (const r of scan.runtimes) out.push(`| ${r.status} | ${esc(r.runtime)} | ${code(r.version)} | ${code(r.file)} | ${esc(r.message)} |`);
    out.push('');
  }

  for (const p of PRIORITIES) {
    const rows = scan.findings.filter((f) => f.priority === p && !f.test);
    if (!rows.length) continue;
    out.push(`## ${p}: ${PRIORITY_LABELS[p]}`, '');
    out.push('| Where | Algorithm | Use | Confidence | Code |', '| --- | --- | --- | --- | --- |');
    for (const f of rows) {
      const extra = [f.chain && `chain: ${f.chain}`, f.comment && 'in a comment', ...(f.notes ?? [])].filter(Boolean).join('; ');
      out.push(`| ${code(`${f.file}:${f.line}`)} | ${esc(f.algorithm)}${extra ? ` (${esc(extra)})` : ''} | ${f.use} | ${f.confidence} | ${code(f.snippet.slice(0, 100))} |`);
    }
    out.push('');
  }

  const tests = scan.findings.filter((f) => f.test);
  if (tests.length) {
    out.push('## In tests, fixtures and examples', '', 'Usually not a risk in themselves, but they show what the code under test does, and they need updating with it.', '');
    out.push('| Where | Priority | Algorithm |', '| --- | --- | --- |');
    for (const f of tests) out.push(`| ${code(`${f.file}:${f.line}`)} | ${f.priority} | ${esc(f.algorithm)} |`);
    out.push('');
  }

  if (scan.dependencies?.length) {
    out.push('## Dependencies that do public-key cryptography', '');
    out.push('| Package | Version | Direct | Priority | Manifest | Note |', '| --- | --- | --- | --- | --- | --- |');
    for (const d of scan.dependencies) {
      const direct = d.direct === true ? 'yes' : d.direct === false ? 'no' : '?';
      out.push(`| ${code(`${d.ecosystem}:${d.name}`)} | ${code(d.version || '-')} | ${direct} | ${d.priority} | ${code(d.manifest)} | ${esc(d.note)} |`);
    }
    out.push('');
  }

  if (scan.suppressed?.length) {
    out.push('## Suppressed', '', '| Where | Algorithm | Reason |', '| --- | --- | --- |');
    for (const f of scan.suppressed) out.push(`| ${code(`${f.file}:${f.line}`)} | ${esc(f.algorithm)} | ${esc(f.reason)} |`);
    out.push('');
  }
  return out.join('\n');
}

const SARIF_LEVEL = { P1: 'error', P2: 'warning', P3: 'warning', P4: 'note', CHAIN: 'note', OK: 'none' };

function sarif() {
  const rules = new Map();
  const results = [];
  for (const f of scan.findings) {
    if (f.priority === 'OK') continue;
    if (!rules.has(f.rule)) {
      rules.set(f.rule, {
        id: f.rule,
        shortDescription: { text: `${f.use} using a quantum-vulnerable algorithm` },
        help: { text: `How to fix it: references/${f.ref} in the quantum-safe skill.` },
        properties: { tags: ['security', 'cryptography', 'post-quantum'] },
      });
    }
    results.push({
      ruleId: f.rule,
      level: SARIF_LEVEL[f.priority],
      message: { text: `${f.priority}: ${f.algorithm} (${f.use}).${f.hint ? ' ' + f.hint : ''} See references/${f.ref}.` },
      locations: [{ physicalLocation: { artifactLocation: { uri: f.file }, region: { startLine: f.line, startColumn: f.column ?? 1 } } }],
      partialFingerprints: { 'quantumSafe/v1': f.id },
      properties: { priority: f.priority, algorithm: f.algorithm, use: f.use, confidence: f.confidence, test: f.test },
    });
  }
  return JSON.stringify({
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [{ tool: { driver: { name: 'quantum-safe', version: scan.version, rules: [...rules.values()] } }, results }],
  }, null, 2);
}

// CycloneDX 1.6 cryptographic assets: one component per algorithm, with every place it occurs.
const PRIMITIVE = { 'key-exchange': 'key-agree', encryption: 'pke', signature: 'signature', jwt: 'signature', certificate: 'signature', chain: 'signature', tls: 'key-agree', ssh: 'key-agree', symmetric: 'block-cipher', hash: 'hash', pqc: 'other', agility: 'other' };

function cbom() {
  const byAlgo = new Map();
  for (const f of scan.findings) {
    const key = `${f.algorithm}|${f.use}`;
    if (!byAlgo.has(key)) byAlgo.set(key, { f, occurrences: [] });
    byAlgo.get(key).occurrences.push({ location: f.file, line: f.line, additionalContext: f.snippet });
  }
  const components = [...byAlgo.values()].map(({ f, occurrences }, i) => ({
    type: 'cryptographic-asset',
    'bom-ref': `crypto-${i + 1}`,
    name: f.algorithm,
    cryptoProperties: {
      assetType: f.rule.startsWith('key.') ? 'related-crypto-material' : 'algorithm',
      algorithmProperties: {
        primitive: PRIMITIVE[f.use] ?? 'other',
        nistQuantumSecurityLevel: f.status === 'safe' ? 1 : 0,
      },
    },
    evidence: { occurrences },
    properties: [
      { name: 'quantum-safe:priority', value: f.priority },
      { name: 'quantum-safe:use', value: f.use },
    ],
  }));
  for (const d of scan.dependencies ?? []) {
    components.push({
      type: 'library',
      'bom-ref': `lib-${d.ecosystem}-${d.name}`,
      name: d.name,
      version: d.version || undefined,
      properties: [
        { name: 'quantum-safe:priority', value: d.priority },
        { name: 'quantum-safe:manifest', value: d.manifest },
      ],
    });
  }
  return JSON.stringify({
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    version: 1,
    metadata: { timestamp: scan.scannedAt, tools: { components: [{ type: 'application', name: 'quantum-safe', version: scan.version }] } },
    components,
  }, null, 2);
}

const render = { md: markdown, sarif, cbom }[format];
if (!render) {
  console.error(`Unknown format ${format}: use md, sarif or cbom.`);
  process.exit(2);
}
const text = render() + '\n';
const out = opt('--out');
if (out) {
  writeFileSync(resolve(out), text);
  console.error(`wrote ${resolve(out)}`);
}
else process.stdout.write(text);

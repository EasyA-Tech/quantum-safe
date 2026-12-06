// Runs the rules, the key-material parser and the dependency scan over a repository.

import { createHash } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { RULES } from './rules.mjs';
import { findKeyMaterial } from './keys.mjs';
import { scanDependencies, isManifest } from './deps.mjs';
import { priorityOf, PRIORITIES } from './classify.mjs';
import { walk, readText, isTestPath, globMatcher } from './walk.mjs';

export const VERSION = '0.1.0';

const COMMENT_RE = {
  default: /^\s*(\/\/|\/\*|\*|#)/,
  py: /^\s*#/,
  rb: /^\s*#/,
  config: /^\s*(#|;|\/\/)/,
  sol: /^\s*(\/\/|\/\*|\*)/,
};
const INLINE_IGNORE = /quantum-safe-ignore|qs-ignore/;

const val = (v, m, line) => (typeof v === 'function' ? v(m, line) : v);

function fingerprint(rule, file, snippet, n) {
  return createHash('sha256').update(`${rule}\0${file}\0${snippet.trim().replace(/\s+/g, ' ')}\0${n}`).digest('hex').slice(0, 16);
}

// .quantum-safe-ignore: one entry per line, `#` starts a comment.
//   path/or/glob/**          skip these files
//   rule:<rule-id>           suppress a rule everywhere
//   rule:<rule-id> <glob>    suppress a rule in some files
//   <file>:<line>            suppress one finding (reason after `#` is kept)
//   id:<fingerprint>         suppress one finding by its id (survives line moves)
export function loadIgnore(root, extra) {
  const spec = { paths: [], rules: [], lines: new Map(), ids: new Map() };
  // In the repository root, or in the scanner's own folder (for audits that must not touch the repository).
  const file = extra ?? [join(root, '.quantum-safe-ignore'), join(root, '.quantum-safe', 'ignore')].find((f) => existsSync(f)) ?? '';
  if (!existsSync(file)) return spec;
  for (const raw of readFileSync(file, 'utf8').split('\n')) {
    const [body, ...rest] = raw.split('#');
    const reason = rest.join('#').trim();
    const line = body.trim();
    if (!line) continue;
    let m;
    if ((m = line.match(/^rule:(\S+)(?:\s+(\S+))?$/))) spec.rules.push({ id: m[1], match: m[2] ? globMatcher(m[2]) : () => true });
    else if ((m = line.match(/^id:([0-9a-f]{8,})$/))) spec.ids.set(m[1], reason);
    else if ((m = line.match(/^(.+):(\d+)$/))) spec.lines.set(`${m[1]}:${m[2]}`, reason);
    else spec.paths.push(globMatcher(line));
  }
  return spec;
}

export function scanRepo(root, opts = {}) {
  const ignore = loadIgnore(root, opts.ignoreFile);
  const findings = [];
  const suppressed = [];
  const files = [];
  const counts = new Map();
  let scanned = 0;

  // Manifests are found by name, including ones the line scan skips (lockfiles).
  const allFiles = [];
  for (const f of walk(root, { includeVendored: opts.includeVendored, ignore: ignore.paths, everything: true })) allFiles.push(f);

  for (const f of allFiles) {
    if (!f.lang) continue;
    let text;
    try {
      text = readText(f.full);
    } catch {
      continue;
    }
    scanned++;
    files.push(f.rel);
    const test = isTestPath(f.rel);
    const lines = text.split(/\r?\n/);

    const push = (finding, lineText, prevText) => {
      const key = `${finding.rule}|${f.rel}|${(lineText ?? '').trim()}`;
      const n = (counts.get(key) ?? 0) + 1;
      counts.set(key, n);
      finding.id = fingerprint(finding.rule, f.rel, lineText ?? finding.algorithm, n);
      const reason =
        (INLINE_IGNORE.test(lineText ?? '') || INLINE_IGNORE.test(prevText ?? '')) ? 'inline comment'
          : ignore.ids.has(finding.id) ? ignore.ids.get(finding.id) || 'ignore file'
            : ignore.lines.has(`${f.rel}:${finding.line}`) ? ignore.lines.get(`${f.rel}:${finding.line}`) || 'ignore file'
              : ignore.rules.some((r) => r.id === finding.rule && r.match(f.rel)) ? 'rule ignored' : null;
      if (reason) suppressed.push({ ...finding, reason });
      else findings.push(finding);
    };

    // Key material: any file can hold a PEM block or an SSH public key.
    for (const k of findKeyMaterial(text)) {
      const lineText = lines[k.line - 1] ?? '';
      push({
        rule: k.secret ? 'key.private-key' : k.use === 'certificate' ? 'key.certificate' : 'key.public-key',
        file: f.rel, line: k.line, column: 1,
        snippet: k.kind,
        algorithm: k.algo, use: k.use, status: k.status,
        priority: priorityOf(k),
        confidence: 'high',
        test, comment: false, secret: k.secret,
        notes: k.notes,
        ref: 'tls-and-infra.md',
      }, lineText, lines[k.line - 2]);
    }
    if (f.lang === 'key') continue;

    const commentRe = COMMENT_RE[f.lang] ?? COMMENT_RE.default;
    const rules = RULES.filter((r) => !r.langs || r.langs.has(f.lang));
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      if (line.length > 2000 || !line.trim()) continue;
      const seen = new Set();
      for (const rule of rules) {
        const m = rule.re.exec(line);
        if (!m) continue;
        const algorithm = String(val(rule.algo, m, line));
        const use = val(rule.use, m, line);
        const status = val(rule.status, m, line);
        const dedupe = `${algorithm}|${use}`;
        if (seen.has(dedupe)) continue;
        seen.add(dedupe);
        const comment = commentRe.test(line);
        let confidence = rule.conf;
        if (comment) confidence = 'low';
        push({
          rule: rule.id,
          file: f.rel, line: i + 1, column: m.index + 1,
          // A rule that matches a secret reports where it is, never what it is.
          snippet: rule.secret ? '[secret: not shown]' : line.trim().slice(0, 200),
          ...(rule.secret ? { secret: true } : {}),
          algorithm, use, status,
          priority: priorityOf({ use, status }),
          confidence,
          test, comment,
          ...(rule.chain ? { chain: val(rule.chain, m, line) } : {}),
          ...(rule.hint ? { hint: rule.hint } : {}),
          ref: rule.ref,
        }, line, lines[i - 1]);
      }
    }
  }

  const { dependencies, runtimes } = scanDependencies(root, allFiles.filter((f) => isManifest(f.name) || f.name.startsWith('Dockerfile') || /\.ya?ml$/i.test(f.name)));

  const order = (p) => PRIORITIES.indexOf(p);
  findings.sort((a, b) => order(a.priority) - order(b.priority) || a.file.localeCompare(b.file) || a.line - b.line);

  return {
    tool: 'quantum-safe',
    version: VERSION,
    scannedAt: new Date().toISOString(),
    root,
    summary: summarize(findings, dependencies, runtimes, scanned, suppressed.length),
    findings,
    dependencies,
    runtimes,
    suppressed,
  };
}

export function summarize(findings, dependencies, runtimes, files, suppressed) {
  const byPriority = Object.fromEntries(PRIORITIES.map((p) => [p, 0]));
  const inTests = Object.fromEntries(PRIORITIES.map((p) => [p, 0]));
  for (const f of findings) {
    if (f.test) inTests[f.priority]++;
    else byPriority[f.priority]++;
  }
  const algorithms = {};
  for (const f of findings) if (!f.test) algorithms[f.algorithm] = (algorithms[f.algorithm] ?? 0) + 1;
  const chains = [...new Set(findings.filter((f) => f.chain).map((f) => f.chain))];
  return {
    files,
    findings: findings.length,
    byPriority,
    inTests,
    algorithms,
    chains,
    secretsInRepo: findings.filter((f) => f.secret && !f.test).length,
    dependencies: dependencies.length,
    runtimeUpgrades: runtimes.filter((r) => r.status === 'upgrade').length,
    suppressed,
  };
}

// Compares two scans by finding id: what was fixed, what is new, what remains.
export function compare(previous, current) {
  const before = new Map(previous.findings.map((f) => [f.id, f]));
  const after = new Map(current.findings.map((f) => [f.id, f]));
  return {
    fixed: previous.findings.filter((f) => !after.has(f.id)),
    added: current.findings.filter((f) => !before.has(f.id)),
    remaining: current.findings.filter((f) => before.has(f.id)),
  };
}

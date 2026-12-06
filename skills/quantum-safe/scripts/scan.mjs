#!/usr/bin/env node
// Inventories quantum-vulnerable cryptography in a repository.
//
//   node scan.mjs [root] [options]
//
//   --json <file>         write the full result as JSON (default: <root>/.quantum-safe/scan.json)
//   --no-json             don't write JSON
//   --baseline <file>     compare with an earlier scan: what was fixed, what is new
//   --fail-on <list>      exit 1 if any non-test finding has one of these priorities (e.g. P1,P2)
//   --include-vendored    also scan vendor/, third_party/ and similar folders
//   --ignore-file <file>  use this ignore file instead of <root>/.quantum-safe-ignore (or <root>/.quantum-safe/ignore)
//   --quiet               print nothing but errors
//
// No dependencies; needs Node 18 or later.

import { writeFileSync, readFileSync, mkdirSync } from 'node:fs';
import { resolve, dirname, join } from 'node:path';
import { scanRepo, compare } from './lib/engine.mjs';
import { PRIORITIES, PRIORITY_LABELS } from './lib/classify.mjs';

function parseArgs(argv) {
  const opts = { root: '.', json: undefined, writeJson: true };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const next = () => {
      if (i + 1 >= argv.length) throw new Error(`${a} needs a value`);
      return argv[++i];
    };
    if (a === '--json') opts.json = next();
    else if (a === '--no-json') opts.writeJson = false;
    else if (a === '--baseline') opts.baseline = next();
    else if (a === '--fail-on') opts.failOn = next().split(',').map((s) => s.trim().toUpperCase());
    else if (a === '--include-vendored') opts.includeVendored = true;
    else if (a === '--ignore-file') opts.ignoreFile = next();
    else if (a === '--quiet') opts.quiet = true;
    else if (a === '-h' || a === '--help') opts.help = true;
    else if (a.startsWith('-')) throw new Error(`Unknown option ${a}`);
    else opts.root = a;
  }
  return opts;
}

function main() {
  let opts;
  try {
    opts = parseArgs(process.argv.slice(2));
  } catch (e) {
    console.error(e.message);
    process.exit(2);
  }
  if (opts.help) {
    console.log(readFileSync(new URL(import.meta.url), 'utf8').split('\n').slice(1, 15).map((l) => l.replace(/^\/\/ ?/, '')).join('\n'));
    return;
  }

  const root = resolve(opts.root);
  const result = scanRepo(root, { includeVendored: opts.includeVendored, ignoreFile: opts.ignoreFile && resolve(opts.ignoreFile) });
  result.root = '.';

  if (opts.baseline) {
    const previous = JSON.parse(readFileSync(resolve(opts.baseline), 'utf8'));
    const diff = compare(previous, result);
    result.comparison = {
      baseline: opts.baseline,
      fixed: diff.fixed.length,
      added: diff.added.length,
      remaining: diff.remaining.length,
      fixedIds: diff.fixed.map((f) => f.id),
      addedIds: diff.added.map((f) => f.id),
    };
  }

  const out = opts.json ? resolve(opts.json) : join(root, '.quantum-safe', 'scan.json');
  if (opts.writeJson) {
    mkdirSync(dirname(out), { recursive: true });
    writeFileSync(out, JSON.stringify(result, null, 2) + '\n');
  }

  if (!opts.quiet) {
    const s = result.summary;
    const line = (p) => `  ${p.padEnd(5)} ${String(s.byPriority[p]).padStart(4)}${s.inTests[p] ? `  (+${s.inTests[p]} in tests)` : ''}  ${PRIORITY_LABELS[p]}`;
    console.log(`quantum-safe ${result.version}: ${s.files} files, ${s.findings} findings`);
    for (const p of PRIORITIES) console.log(line(p));
    if (s.secretsInRepo) console.log(`  ! ${s.secretsInRepo} private key(s) committed to the repository`);
    console.log(`  ${s.dependencies} crypto dependencies, ${s.runtimeUpgrades} runtime/library upgrade(s) that bring post-quantum support`);
    if (s.chains.length) console.log(`  blockchains: ${s.chains.join(', ')}`);
    if (s.suppressed) console.log(`  ${s.suppressed} suppressed by .quantum-safe-ignore or inline comments`);
    if (result.comparison) {
      const c = result.comparison;
      console.log(`  vs baseline: ${c.fixed} fixed, ${c.added} new, ${c.remaining} remaining`);
    }
    if (opts.writeJson) console.log(`  wrote ${out}`);
  }

  if (opts.failOn) {
    const failing = result.findings.filter((f) => !f.test && opts.failOn.includes(f.priority));
    if (failing.length) {
      if (!opts.quiet) console.error(`${failing.length} finding(s) at ${opts.failOn.join('/')}: failing.`);
      process.exit(1);
    }
  }
}

main();

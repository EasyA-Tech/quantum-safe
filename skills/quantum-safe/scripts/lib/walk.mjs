// Walks a repository and yields the text files worth scanning.
// No dependencies: Node's own fs and path only.

import { readdirSync, statSync, readFileSync, openSync, readSync, closeSync } from 'node:fs';
import { join, relative, extname, basename, sep } from 'node:path';

// Folders that hold other people's code, build output or caches.
export const SKIP_DIRS = new Set([
  '.git', '.hg', '.svn', 'node_modules', 'bower_components', 'jspm_packages',
  'vendor', 'third_party', 'third-party', 'external', 'deps',
  'dist', 'build', 'out', 'target', 'bin', 'obj', '.next', '.nuxt', '.svelte-kit',
  '.dart_tool', '.pub-cache', 'Pods', 'Carthage', 'DerivedData', '.build', '.swiftpm',
  '.gradle', '.idea', '.vscode', '.cargo', '__pycache__', '.venv', 'venv', 'env',
  '.tox', '.mypy_cache', '.pytest_cache', 'site-packages', 'coverage', '.nyc_output',
  '.quantum-safe', '.terraform', '.serverless', '.firebase', '.turbo', '.cache', '.parcel-cache',
]);

// Folders above that are only vendored code: --include-vendored scans them.
const VENDORED = new Set(['vendor', 'third_party', 'third-party', 'external', 'deps']);

export const LANG_BY_EXT = {
  '.js': 'js', '.mjs': 'js', '.cjs': 'js', '.jsx': 'js',
  '.ts': 'js', '.tsx': 'js', '.mts': 'js', '.cts': 'js', '.vue': 'js', '.svelte': 'js',
  '.py': 'py', '.pyi': 'py',
  '.go': 'go',
  '.rs': 'rs',
  '.java': 'java', '.kt': 'java', '.kts': 'java', '.scala': 'java', '.groovy': 'java',
  '.cs': 'cs',
  '.rb': 'rb',
  '.php': 'php',
  '.swift': 'swift',
  '.dart': 'dart',
  '.c': 'c', '.h': 'c', '.cc': 'c', '.cpp': 'c', '.cxx': 'c', '.hpp': 'c', '.hh': 'c', '.m': 'c', '.mm': 'c',
  '.sol': 'sol',
  '.move': 'move',
  '.conf': 'config', '.cnf': 'config', '.cfg': 'config', '.ini': 'config',
  '.yaml': 'config', '.yml': 'config', '.toml': 'config', '.tf': 'config', '.hcl': 'config',
  '.properties': 'config', '.xml': 'config', '.json': 'config', '.env': 'config',
  '.sh': 'config', '.bash': 'config', '.zsh': 'config', '.ps1': 'config',
  '.pem': 'key', '.crt': 'key', '.cer': 'key', '.key': 'key', '.pub': 'key', '.der': 'key',
};

// Files without a telling extension, recognised by name.
const LANG_BY_NAME = {
  'nginx.conf': 'config', 'sshd_config': 'config', 'ssh_config': 'config',
  'Caddyfile': 'config', 'haproxy.cfg': 'config', 'Dockerfile': 'config',
  'authorized_keys': 'key', 'known_hosts': 'key',
  'id_rsa': 'key', 'id_ecdsa': 'key', 'id_ed25519': 'key', 'id_dsa': 'key',
};

// Lockfiles are read by the dependency scan, not line by line.
const SKIP_FILES = new Set([
  'package-lock.json', 'yarn.lock', 'pnpm-lock.yaml', 'bun.lockb', 'npm-shrinkwrap.json',
  'Cargo.lock', 'go.sum', 'poetry.lock', 'Pipfile.lock', 'uv.lock', 'Gemfile.lock',
  'composer.lock', 'pubspec.lock', 'Podfile.lock', 'Package.resolved', 'packages.lock.json',
  'gradle.lockfile',
]);

const MAX_BYTES = 1_000_000;

export function languageOf(path) {
  const name = basename(path);
  if (LANG_BY_NAME[name]) return LANG_BY_NAME[name];
  if (name.startsWith('Dockerfile')) return 'config';
  return LANG_BY_EXT[extname(name).toLowerCase()] ?? null;
}

function looksBinary(path) {
  const fd = openSync(path, 'r');
  try {
    const buf = Buffer.alloc(512);
    const n = readSync(fd, buf, 0, 512, 0);
    return buf.subarray(0, n).includes(0);
  } finally {
    closeSync(fd);
  }
}

export function isTestPath(rel) {
  return /(^|[\\/])(test|tests|__tests__|spec|specs|testdata|fixtures?|mocks?|integration_test|e2e|examples?|samples?|benchmarks?|(?!latest|contest)\w+test|testutils?|test_?helpers?)([\\/]|$)/i.test(rel)
    || /([._-](test|spec)|_test)\.[a-z]+$/i.test(rel)
    || /(^|[\\/])test_[^\\/]+\.py$/i.test(rel);
}

// With `everything`, also yields files the line scan skips (lockfiles, unknown types) with
// `lang: null`, so the dependency scan can find manifests by name.
export function* walk(root, { includeVendored = false, ignore = [], everything = false } = {}) {
  const stack = [root];
  while (stack.length) {
    const dir = stack.pop();
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const entry of entries) {
      const full = join(dir, entry.name);
      const rel = relative(root, full).split(sep).join('/');
      if (ignore.some((g) => g(rel))) continue;
      if (entry.isDirectory()) {
        if (SKIP_DIRS.has(entry.name) && !(includeVendored && VENDORED.has(entry.name))) continue;
        stack.push(full);
        continue;
      }
      if (!entry.isFile()) continue;
      const generated = /\.min\.(js|css)$|\.map$|\.g\.dart$|\.freezed\.dart$|\.pb\.(go|dart)$/.test(entry.name);
      const lang = SKIP_FILES.has(entry.name) || generated ? null : languageOf(full);
      if (!lang) {
        if (everything && !generated) yield { full, rel, lang: null, name: entry.name };
        continue;
      }
      let size;
      try {
        size = statSync(full).size;
      } catch {
        continue;
      }
      if (size === 0 || size > MAX_BYTES) continue;
      if (lang !== 'key' && looksBinary(full)) continue;
      yield { full, rel, lang, name: entry.name };
    }
  }
}

export function readText(full) {
  return readFileSync(full, 'utf8');
}

// Turns simple globs from .quantum-safe-ignore into matchers.
// Supports `*` (within a path segment), `**` (any depth) and a trailing `/` for folders.
export function globMatcher(glob) {
  let g = glob.trim();
  if (g.endsWith('/')) g += '**';
  const re = g
    .replace(/[.+^${}()|[\]\\]/g, '\\$&')
    .replace(/\*\*\//g, '\u0000')
    .replace(/\*\*/g, '\u0001')
    .replace(/\*/g, '[^/]*')
    .replace(/\?/g, '[^/]')
    .replace(/\u0000/g, '(?:.*/)?')
    .replace(/\u0001/g, '.*');
  const anchored = g.includes('/') ? `^${re}$` : `(^|/)${re}$`;
  const rx = new RegExp(anchored);
  return (rel) => rx.test(rel);
}

// Reads package manifests and lockfiles, and runtime version pins, and reports
//  - dependencies that do public-key cryptography (from catalog.mjs), and
//  - runtimes or libraries pinned below the version that brought post-quantum support
//    (see references/sources.md for where each threshold comes from).

import { readFileSync, existsSync } from 'node:fs';
import { join, basename, dirname } from 'node:path';
import { CATALOG } from './catalog.mjs';
import { priorityOf } from './classify.mjs';

const MANIFESTS = {
  'package.json': 'npm', 'package-lock.json': 'npm', 'npm-shrinkwrap.json': 'npm',
  'requirements.txt': 'pypi', 'requirements.in': 'pypi', 'pyproject.toml': 'pypi', 'Pipfile': 'pypi', 'setup.py': 'pypi', 'setup.cfg': 'pypi',
  'go.mod': 'go',
  'Cargo.toml': 'cargo', 'Cargo.lock': 'cargo',
  'pom.xml': 'maven', 'build.gradle': 'maven', 'build.gradle.kts': 'maven', 'libs.versions.toml': 'maven',
  'Gemfile': 'rubygems',
  'composer.json': 'composer',
  'pubspec.yaml': 'pub', 'pubspec.lock': 'pub',
};

export function isManifest(name) {
  return MANIFESTS[name] || /^requirements[-_.\w]*\.txt$/.test(name) || name.endsWith('.csproj') || name.endsWith('.fsproj') || name === 'Directory.Packages.props';
}

function ecosystemOf(name) {
  if (MANIFESTS[name]) return MANIFESTS[name];
  if (/^requirements[-_.\w]*\.txt$/.test(name)) return 'pypi';
  return 'nuget';
}

const read = (p) => {
  try {
    return readFileSync(p, 'utf8');
  } catch {
    return '';
  }
};

// Returns [{name, version}] for one manifest. Version is the declared range or pin, or ''.
function parseManifest(path, eco) {
  const text = read(path);
  const name = basename(path);
  const out = [];
  const add = (n, v = '') => n && out.push({ name: n.trim(), version: String(v).trim(), direct: true });

  switch (eco) {
    case 'npm': {
      try {
        const j = JSON.parse(text);
        if (j.lockfileVersion && j.packages) {
          // package-lock v2/v3: every installed package; the root entry lists the direct ones.
          const root = j.packages[''] ?? {};
          const directs = new Set(Object.keys({ ...root.dependencies, ...root.devDependencies, ...root.optionalDependencies, ...root.peerDependencies }));
          for (const [path, info] of Object.entries(j.packages)) {
            if (!path) continue;
            const n = path.slice(path.lastIndexOf('node_modules/') + 'node_modules/'.length);
            out.push({ name: n, version: info.version ?? '', direct: directs.has(n) && path === `node_modules/${n}` });
          }
          break;
        }
        for (const k of ['dependencies', 'devDependencies', 'peerDependencies', 'optionalDependencies']) {
          for (const [n, v] of Object.entries(j[k] ?? {})) add(n, v);
        }
        if (j.engines?.node) out.engines = j.engines.node;
      } catch { /* not JSON */ }
      break;
    }
    case 'pypi': {
      if (name === 'pyproject.toml' || name === 'setup.cfg' || name === 'setup.py' || name === 'Pipfile') {
        // Look for each known package by name: these files have too many shapes to parse.
        for (const pkg of Object.keys(CATALOG.pypi)) {
          const esc = pkg.replace(/[-_.]/g, '[-_.]'); // catalog names are [a-z0-9._-] only
          const m = text.match(new RegExp(`(?:^|["'\\s,\\[])${esc}(?![\\w.-])(?:\\[[^\\]]*\\])?\\s*(?:["']?\\s*=\\s*["']|)([<>=!~^]=?\\s*[\\d.*]+)?`, 'im'));
          if (m) add(pkg, m[1] || '');
        }
      } else {
        for (const line of text.split('\n')) {
          const m = line.replace(/#.*/, '').match(/^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*(.*)$/);
          if (m && !m[1].startsWith('-')) add(m[1].toLowerCase(), m[2]);
        }
      }
      break;
    }
    case 'go': {
      for (const m of text.matchAll(/^\s*(?:require\s+)?([a-z0-9.-]+\.[a-z]{2,}\/[^\s]+)\s+(v[^\s]+)/gm)) add(m[1], m[2]);
      break;
    }
    case 'cargo': {
      if (name === 'Cargo.lock') {
        for (const m of text.matchAll(/\[\[package\]\]\s*\nname\s*=\s*"([^"]+)"\s*\nversion\s*=\s*"([^"]+)"/g)) out.push({ name: m[1], version: m[2], direct: null });
      } else {
        let inDeps = false;
        for (const line of text.split('\n')) {
          const sec = line.match(/^\s*\[([^\]]+)\]/);
          if (sec) {
            inDeps = /(^|\.)(dev-|build-)?dependencies$/.test(sec[1]);
            const inline = sec[1].match(/(?:^|\.)(?:dev-|build-)?dependencies\.([A-Za-z0-9_-]+)$/);
            if (inline) add(inline[1]);
            continue;
          }
          if (!inDeps) continue;
          const m = line.match(/^\s*([A-Za-z0-9_-]+)\s*=\s*(?:"([^"]*)"|\{[^}]*version\s*=\s*"([^"]*)")?/);
          if (m) add(m[1], m[2] || m[3] || '');
        }
      }
      break;
    }
    case 'maven': {
      if (name === 'pom.xml') {
        for (const m of text.matchAll(/<dependency>[\s\S]*?<groupId>([^<]+)<\/groupId>[\s\S]*?<artifactId>([^<]+)<\/artifactId>(?:[\s\S]*?<version>([^<]+)<\/version>)?[\s\S]*?<\/dependency>/g)) {
          add(`${m[1]}:${m[2]}`, m[3] || '');
        }
      } else {
        for (const m of text.matchAll(/["']([\w.-]+):([\w.-]+)(?::([\w.+-]+))?["']/g)) add(`${m[1]}:${m[2]}`, m[3] || '');
        for (const m of text.matchAll(/(?:module|group)\s*=\s*"([\w.-]+)(?::([\w.-]+))?"/g)) if (m[2]) add(`${m[1]}:${m[2]}`);
      }
      break;
    }
    case 'rubygems': {
      for (const m of text.matchAll(/^\s*gem\s+["']([^"']+)["'](?:\s*,\s*["']([^"']+)["'])?/gm)) add(m[1], m[2] || '');
      break;
    }
    case 'composer': {
      try {
        const j = JSON.parse(text);
        for (const k of ['require', 'require-dev']) for (const [n, v] of Object.entries(j[k] ?? {})) add(n, v);
      } catch { /* not JSON */ }
      break;
    }
    case 'pub': {
      if (name === 'pubspec.lock') {
        for (const m of text.matchAll(/^ {2}([a-z0-9_]+):\n((?: {4,}.*\n)*)/gm)) {
          const v = m[2].match(/^ {4}version: "([^"]+)"/m)?.[1] ?? '';
          const dep = m[2].match(/^ {4}dependency: "?([^"\n]+)"?/m)?.[1] ?? "";
          out.push({ name: m[1], version: v, direct: dep ? dep.startsWith('direct') : null });
        }
      } else {
        let inDeps = false;
        for (const line of text.split('\n')) {
          if (/^\S/.test(line)) inDeps = /^(dependencies|dev_dependencies|dependency_overrides):/.test(line);
          else if (inDeps) {
            const m = line.match(/^ {2}([a-z0-9_]+):\s*(.*)$/);
            if (m) add(m[1], m[2].replace(/^["']|["']$/g, ''));
          }
        }
        const sdk = text.match(/^environment:\s*\n(?:\s+.*\n)*?\s+sdk:\s*["']?([^"'\n]+)/m);
        if (sdk) out.sdk = sdk[1];
      }
      break;
    }
    case 'nuget': {
      for (const m of text.matchAll(/<Package(?:Reference|Version)\s+Include="([^"]+)"(?:\s+Version="([^"]+)")?/g)) add(m[1], m[2] || '');
      const tf = text.match(/<TargetFrameworks?>([^<]+)<\/TargetFrameworks?>/);
      if (tf) out.targetFramework = tf[1];
      break;
    }
  }
  return out;
}

// "1.2.3", "^1.2.3", ">=1.2", "~=47.0", "v0.23.27" → [1,2,3]; null when no version is readable.
export function versionOf(spec) {
  const m = String(spec ?? '').match(/(\d+)(?:\.(\d+))?(?:\.(\d+))?/);
  return m ? [Number(m[1]), Number(m[2] ?? 0), Number(m[3] ?? 0)] : null;
}

export function below(v, min) {
  if (!v) return false;
  for (let i = 0; i < 3; i++) {
    if ((v[i] ?? 0) !== (min[i] ?? 0)) return (v[i] ?? 0) < (min[i] ?? 0);
  }
  return false;
}

// Runtime and library versions with a post-quantum threshold. See references/sources.md.
function runtimeChecks(root, manifests, depsFound) {
  const out = [];
  const note = (runtime, file, version, status, message) => out.push({ runtime, file, version, status, message });

  // Node.js
  const nodePins = [];
  for (const f of ['.nvmrc', '.node-version']) if (existsSync(join(root, f))) nodePins.push({ file: f, v: read(join(root, f)).trim() });
  for (const m of manifests) if (m.engines) nodePins.push({ file: m.file, v: m.engines });
  for (const d of manifests.filter((x) => x.dockerfile)) for (const v of d.node) nodePins.push({ file: d.file, v });
  for (const { file, v } of nodePins) {
    const ver = versionOf(v);
    if (!ver) continue;
    const range = /[<>^~*x|]/.test(v);
    const bareMajor = !range && /^\D*\d+\D*$/.test(v.trim()); // "24", "v22", "node 20"
    // A bare major means the newest release of that line.
    const hybrid = ver[0] >= 25 || (ver[0] === 24 && (bareMajor || ver[1] >= 5)) || (ver[0] === 22 && (bareMajor || ver[1] >= 20));
    const apis = ver[0] >= 25 || (ver[0] === 24 && (bareMajor || ver[1] >= 7));
    if (range) note('Node.js', file, v, 'check', 'A range: whichever Node actually runs decides. Hybrid TLS by default needs 24.5+ or 22.20+; ML-KEM and ML-DSA in `crypto` need 24.7+ (on OpenSSL 3.5+).');
    else if (!hybrid) note('Node.js', file, v, 'upgrade', "Below 24.5 / 22.20: TLS connections made by Node don't offer hybrid post-quantum key exchange. Node 24.7+ also has ML-KEM and ML-DSA in `crypto`.");
    else if (!apis) note('Node.js', file, v, 'partial', 'Hybrid TLS is on by default. ML-KEM and ML-DSA in `crypto` need 24.7+ (on OpenSSL 3.5+).');
    else note('Node.js', file, v, 'ok', 'Hybrid TLS by default; ML-KEM and ML-DSA available in `crypto` (on OpenSSL 3.5+).');
  }

  // Go
  for (const m of manifests.filter((x) => x.eco === 'go')) {
    const text = read(m.path);
    const go = text.match(/^go\s+(\d+\.\d+(?:\.\d+)?)/m)?.[1];
    const tc = text.match(/^toolchain\s+go(\d+\.\d+(?:\.\d+)?)/m)?.[1];
    const v = tc || go;
    const ver = versionOf(v);
    if (!ver) continue;
    if (below(ver, [1, 24, 0])) note('Go', m.file, v, 'upgrade', 'Below 1.24: crypto/tls has no hybrid post-quantum key exchange and there is no crypto/mlkem.');
    else if (below(ver, [1, 27, 0])) note('Go', m.file, v, 'partial', 'Hybrid TLS by default and crypto/mlkem. ML-DSA (crypto/mldsa, and in x509) needs 1.27.');
    else note('Go', m.file, v, 'ok', 'Hybrid TLS by default, crypto/mlkem and crypto/mldsa.');
  }

  // JDK
  for (const d of manifests.filter((x) => x.dockerfile)) {
    for (const v of d.java) {
      const ver = versionOf(v);
      if (!ver) continue;
      if (ver[0] < 24) note('JDK', d.file, v, 'upgrade', 'JDK 24 is the first feature release with ML-KEM/ML-DSA (some vendor 21.x updates have them too: try KeyPairGenerator.getInstance("ML-KEM-768")). Bouncy Castle 1.79+ has them on any JDK. Hybrid TLS by default needs JDK 27.');
      else if (ver[0] < 27) note('JDK', d.file, v, 'partial', 'ML-KEM and ML-DSA APIs available. Hybrid TLS by default needs JDK 27.');
      else note('JDK', d.file, v, 'ok', 'ML-KEM, ML-DSA, and hybrid TLS by default.');
    }
  }
  for (const m of manifests.filter((x) => x.eco === 'maven')) {
    const text = read(m.path);
    // Android apps don't run on the JDK: their target version says nothing about runtime crypto.
    if (/com\.android\.(application|library)|android\s*\{/.test(text)) continue;
    const v = text.match(/<(?:maven\.compiler\.release|java\.version|release)>(?:1\.)?(\d+)</)?.[1]
      || text.match(/jvmToolchain\((\d+)\)|JavaLanguageVersion\.of\((\d+)\)|JavaVersion\.VERSION_(?:1_)?(\d+)/)?.slice(1).find(Boolean);
    if (v && Number(v) < 24) note('JDK', m.file, v, 'check', 'Targets a JDK below 24: ML-KEM/ML-DSA need JDK 24 (or a vendor 21.x update that has them, or Bouncy Castle 1.79+), and hybrid TLS by default needs JDK 27. The JDK that runs it decides.');
  }

  // Libraries with a threshold
  const libs = [
    { eco: 'pypi', name: 'cryptography', min: [48, 0, 0], label: 'pyca/cryptography', msg: 'ML-KEM and ML-DSA need 48+ (47 with AWS-LC/BoringSSL builds); ML-DSA in X.509 needs 49+.' },
    { eco: 'cargo', name: 'rustls', min: [0, 23, 27], label: 'rustls', msg: 'X25519MLKEM768 is on by default from 0.23.27.' },
    { eco: 'maven', name: 'org.bouncycastle:bcprov-jdk18on', min: [1, 79, 0], label: 'Bouncy Castle', msg: 'ML-KEM, ML-DSA and SLH-DSA need 1.79+.' },
    { eco: 'maven', name: 'org.bouncycastle:bcprov-jdk15on', min: [999, 0, 0], label: 'Bouncy Castle (jdk15on)', msg: 'The jdk15on line is end of life: move to bcprov-jdk18on 1.79+ for ML-KEM, ML-DSA and SLH-DSA.' },
  ];
  for (const lib of libs) {
    for (const d of depsFound.filter((x) => x.ecosystem === lib.eco && x.name === lib.name)) {
      const ver = versionOf(d.version);
      if (!ver && lib.min[0] !== 999) continue;
      if (below(ver ?? [0, 0, 0], lib.min)) note(lib.label, d.manifest, d.version || '(unpinned)', 'upgrade', lib.msg);
    }
  }

  // .NET
  for (const m of manifests.filter((x) => x.targetFramework)) {
    const v = m.targetFramework.match(/net(\d+)\.\d/)?.[1];
    if (v && Number(v) < 10) note('.NET', m.file, m.targetFramework, 'upgrade', 'Below .NET 10: no MLKem / MLDsa / SlhDsa types.');
  }

  // Reverse proxies and load balancers, from image tags (Dockerfile FROM, compose and Kubernetes image:)
  const PROXIES = {
    traefik: { min: [3, 4, 0], label: 'Traefik', ok: 'Built on Go 1.24+: offers X25519MLKEM768 by default unless curvePreferences is set. Its ACME certificates stay classical (RSA-4096 by default).', old: 'Below v3.4 (built on Go below 1.24): no hybrid post-quantum key exchange. v3.4+ offers X25519MLKEM768 by default.' },
    caddy: { min: [2, 10, 0], label: 'Caddy', ok: 'X25519MLKEM768 is first in its default curves unless `curves` is set. Its certificates stay classical.', old: 'Below 2.10: no hybrid post-quantum key exchange by default. 2.10+ puts X25519MLKEM768 first.' },
  };
  const CHECK = { nginx: 'nginx', haproxy: 'HAProxy', 'envoyproxy/envoy': 'Envoy', httpd: 'Apache httpd' };
  for (const { file, image, tag } of manifests.flatMap((m) => (m.images ?? []).map((i) => ({ file: m.file, ...i })))) {
    const p = PROXIES[image];
    if (p) {
      const ver = versionOf(tag);
      if (!ver || /latest/.test(tag)) note(p.label, file, tag, 'check', `Unpinned tag: ${p.old}`);
      else note(p.label, file, tag, below(ver, p.min) ? 'upgrade' : 'ok', below(ver, p.min) ? p.old : p.ok);
    } else if (CHECK[image]) {
      note(CHECK[image], file, tag, 'check', 'TLS here comes from the TLS library this image is built with: OpenSSL 3.5+, BoringSSL or AWS-LC offer X25519MLKEM768, and the groups setting (ssl_ecdh_curve, ssl-default-bind-curves, ecdh_curves) must include it. Probe the endpoint to see what it negotiates.');
    }
  }

  // Dart / Flutter
  for (const m of manifests.filter((x) => x.sdk)) {
    note('Dart', m.file, m.sdk, 'info', 'Recent dart:io negotiates X25519MLKEM768 by default (seen with Dart 3.13.7); there is no API to choose TLS groups. Check with the probe in references/languages/dart.md.');
  }
  return out;
}

function dockerPins(path) {
  const text = read(path);
  const node = [...text.matchAll(/^\s*FROM\s+(?:--platform=\S+\s+)?(?:[\w./-]*\/)?node:(\d+(?:\.\d+){0,2})/gim)].map((m) => m[1]);
  const java = [...text.matchAll(/^\s*FROM\s+(?:--platform=\S+\s+)?(?:[\w./-]*\/)?(?:eclipse-temurin|openjdk|amazoncorretto|azul\/zulu-openjdk|bellsoft\/liberica-openjdk\w*):(\d+)/gim)].map((m) => m[1]);
  return { node, java, images: proxyImages(text) };
}

const IMAGE_RE = /^\s*(?:FROM\s+(?:--platform=\S+\s+)?|-?\s*image:\s*["']?)(?:docker\.io\/)?(?:library\/)?(traefik|caddy|nginx|haproxy|envoyproxy\/envoy|httpd)(?::([\w.-]+))?/gim;
function proxyImages(text) {
  return [...text.matchAll(IMAGE_RE)].map((m) => ({ image: m[1].toLowerCase(), tag: m[2] ?? 'latest' }));
}

// files: the walk's list of {full, rel} for every file (manifests are found by name).
export function scanDependencies(root, files) {
  const manifests = [];
  const deps = [];
  const seen = new Set();
  for (const f of files) {
    const name = basename(f.rel);
    if (name.startsWith('Dockerfile')) {
      manifests.push({ file: f.rel, path: f.full, dockerfile: true, ...dockerPins(f.full) });
      continue;
    }
    if (/\.ya?ml$/i.test(name) && !/lock/i.test(name)) {
      const images = proxyImages(read(f.full));
      if (images.length) manifests.push({ file: f.rel, path: f.full, images });
    }
    if (!isManifest(name)) continue;
    const eco = ecosystemOf(name);
    const parsed = parseManifest(f.full, eco);
    manifests.push({ file: f.rel, path: f.full, eco, engines: parsed.engines, sdk: parsed.sdk, targetFramework: parsed.targetFramework });
    const catalog = CATALOG[eco] ?? {};
    for (const { name: dep, version, direct } of parsed) {
      const key = eco === 'go' ? dep.replace(/\/v\d+$/, (s) => (catalog[dep] ? s : '')) : dep;
      const entry = catalog[dep] ?? catalog[key] ?? catalog[dep.toLowerCase()];
      if (!entry) continue;
      const id = `${eco}|${dep}|${dirname(f.rel)}`;
      if (seen.has(id)) {
        // Prefer the lockfile's exact version over a manifest range.
        const prev = deps.find((d) => d.id === id);
        if (prev && /lock/i.test(name) && version) prev.version = version;
        if (prev && direct) prev.direct = true;
        continue;
      }
      seen.add(id);
      deps.push({
        id,
        ecosystem: eco,
        name: dep,
        version,
        direct,
        manifest: f.rel,
        use: entry.use,
        note: entry.note,
        priority: entry.pqc ? 'OK' : entry.use === 'mixed' ? 'P2' : priorityOf({ use: entry.use, status: 'vulnerable' }),
      });
    }
  }
  return { dependencies: deps.map(({ id, ...d }) => d), runtimes: runtimeChecks(root, manifests, deps) };
}

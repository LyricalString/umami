// Raises vulnerable transitive dependencies to their lowest patched version, as exact
// overrides in pnpm-workspace.yaml. Reads `pnpm audit --json` on stdin.
//
// `pnpm audit --fix` isn't used because it exempts the patched versions from
// minimumReleaseAge and has no effect on packages that already have an override.
import { readFileSync, writeFileSync } from 'node:fs';

const FILE = 'pnpm-workspace.yaml';
const parse = version => version.split('.').map(Number);
const compare = (a, b) => {
  const [x, y] = [parse(a), parse(b)];
  return x[0] - y[0] || x[1] - y[1] || x[2] - y[2];
};

const { advisories } = JSON.parse(readFileSync(0, 'utf8'));

// One fix per package and release line, covering every advisory that affects it.
const fixes = new Map();
for (const advisory of Object.values(advisories)) {
  const { module_name: name, vulnerable_versions: range, patched_versions: patched } = advisory;
  const target = patched?.match(/^>=\s*(\d+\.\d+\.\d+)(?:\s|$)/)?.[1];
  if (!target) {
    console.error(`No usable patched version for ${name} (${range}): fix it by hand.`);
    continue;
  }
  const from = range.match(/>=?\s*(\d+\.\d+\.\d+)/)?.[1] ?? '0.0.0';
  // Two advisories on the same release line: keep the widest range and the highest target.
  const key = `${name} ${parse(target)[0]}`;
  const seen = fixes.get(key);
  fixes.set(key, {
    name,
    from: seen && compare(seen.from, from) < 0 ? seen.from : from,
    target: seen && compare(seen.target, target) > 0 ? seen.target : target,
  });
}

const lines = readFileSync(FILE, 'utf8').split('\n');
const start = lines.indexOf('overrides:');
if (start === -1) throw new Error(`No overrides block in ${FILE}`);

for (const { name, from, target } of fixes.values()) {
  // An existing override wins over a new one, so raise its version too.
  for (let i = start + 1; i < lines.length; i++) {
    const [, prefix, pkg, version] =
      lines[i].match(/^(\s+'?((?:@[^@/]+\/)?[^@'>]+)@[^']*'?: )\^?(\d+\.\d+\.\d+)$/) ?? [];
    if (pkg === name && compare(version, from) >= 0 && compare(version, target) < 0) {
      lines[i] = prefix + target;
    }
  }
  const range = from === '0.0.0' ? `<${target}` : `>=${from} <${target}`;
  const entry = `  '${name}@${range}': ${target}`;
  if (!lines.includes(entry)) lines.splice(start + 1, 0, entry);
  console.log(`- \`${name}\` to ${target}`);
}

writeFileSync(FILE, lines.join('\n'));

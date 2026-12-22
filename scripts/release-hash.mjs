/**
 * Computes deterministic SHA-256 hashes for every file in a build directory
 * (default frontend/dist) and writes SHA256SUMS + BUILD_HASH into it.
 * Usage: node scripts/release-hash.mjs [dir]
 */
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

const dir = path.resolve(process.argv[2] || 'frontend/dist');
const files = [];
(function walk(current) {
  for (const entry of fs.readdirSync(current, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
    const full = path.join(current, entry.name);
    if (entry.name === 'SHA256SUMS' || entry.name === 'BUILD_HASH') continue;
    if (entry.isDirectory()) walk(full);
    else files.push(full);
  }
})(dir);

const rows = files.map((file) => {
  const rel = path.relative(dir, file).replace(/\\/g, '/');
  const hash = crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');
  return { rel, hash };
});
const lines = rows.map(({ rel, hash }) => `${hash}  ${rel}`).join('\n') + '\n';
const tree = crypto.createHash('sha256').update(rows.map(({ rel, hash }) => `${rel}:${hash}\n`).join('')).digest('hex');
fs.writeFileSync(path.join(dir, 'SHA256SUMS'), lines);
fs.writeFileSync(path.join(dir, 'BUILD_HASH'), `${tree}\n`);
console.log(`dist tree SHA-256: ${tree}`);
console.log(`files hashed: ${rows.length}`);

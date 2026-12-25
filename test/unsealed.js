// The isolation tiers as they are when a cell has got past its seal: a copy of the package in which cells keep node:fs
// as Node made it. For tests of what stands behind the seal (the shard's channel, the quarantine).
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync, copyFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

export async function unsealed() {
  const dir = mkdtempSync(path.join(tmpdir(), 'lootless-unsealed-'));
  process.on('exit', () => rmSync(dir, { recursive: true, force: true }));
  cpSync(fileURLToPath(new URL('../src', import.meta.url)), path.join(dir, 'src'), { recursive: true });
  copyFileSync(fileURLToPath(new URL('../package.json', import.meta.url)), path.join(dir, 'package.json'));
  const file = path.join(dir, 'src', 'isolation', 'seal-shared.js');
  const text = readFileSync(file, 'utf8');
  const opened = text.replace('const read = sealFiles(fs, fs.promises);', 'const read = fs.readFileSync;');
  if (opened === text) throw new Error('test/unsealed.js: the seal it opens has changed');
  writeFileSync(file, opened);
  return import(pathToFileURL(path.join(dir, 'src', 'isolation', 'index.js')).href);
}

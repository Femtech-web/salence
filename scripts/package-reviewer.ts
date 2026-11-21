import { copyFile, lstat, mkdir, mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import { constants } from 'node:fs';
import { createHash } from 'node:crypto';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';

// Operator-only packaging. Fixed allowlist; no Git state, signer, environment,
// private notes, dependencies or generated artifacts can enter the source copy.
async function main() {
  const output = process.argv[2];
  if (!output || !/^dist\/release\/salence-[a-z0-9.-]+\.tar\.gz$/.test(output)) throw Error('Supply a new dist/release/salence-NAME.tar.gz');
  const staging = await mkdtemp(join(tmpdir(), 'telegraph-reviewer-'));
  const root = join(staging, 'salence'); await mkdir(root);
  const hashes: Record<string, string> = {};
  const copy = async (file: string) => {
    if ((await lstat(file)).isSymbolicLink()) throw Error('Source symlink refused.');
    const bytes = await readFile(file);
    await mkdir(dirname(join(root, file)), { recursive: true });
    await writeFile(join(root, file), bytes, { flag: 'wx' });
    hashes[file] = createHash('sha256').update(bytes).digest('hex');
  };
  const walk = async (directory: string, extension: string) => {
    for (const entry of await readdir(directory, { withFileTypes: true })) {
      if (entry.isSymbolicLink()) throw Error('Source symlink refused.');
      if (entry.name.startsWith('.')) continue;
      const file = join(directory, entry.name);
      if (entry.isDirectory()) await walk(file, extension);
      else if (entry.isFile() && entry.name.endsWith(extension)) await copy(file);
    }
  };
  try {
    for (const file of ['README.md', 'PRODUCT_BRIEF.md', 'IMPLEMENTATION_PLAN.md', 'INTENT_READINESS.md', 'package.json', 'package-lock.json', 'tsconfig.json', 'wrangler.jsonc', 'Dockerfile', '.dockerignore', '.gitignore', '.nvmrc', '.env.example']) await copy(file);
    for (const directory of ['src', 'scripts', 'test']) await walk(directory, '.ts');
    for (const directory of ['examples', 'benchmark', 'docs/evidence']) await walk(directory, '.json');
    await writeFile(join(root, 'REVIEWER_MANIFEST.json'), JSON.stringify({ created_at: new Date().toISOString(), files_sha256: hashes,
      exclusions: ['.git', '.local', '.env and secrets', 'private-notes', 'node_modules', 'dist', '.wrangler'],
      claim: 'Local source/evidence package, not a published repository, independent review, recorded demo or official submission.' }, null, 2) + '\n');
    const tar = promisify(execFile);
    const tarOptions = { maxBuffer: 1024 * 1024, env: { PATH: '/usr/bin:/bin', COPYFILE_DISABLE: '1' } };
    await tar('/usr/bin/tar', ['-czf', join(staging, 'package.tar.gz'), '--exclude=._*', '-C', staging, 'salence'], tarOptions);
    // macOS tar otherwise adds AppleDouble metadata that was never allowlisted.
    // Validate the actual archive, not just the staged source copy.
    const listing = await tar('/usr/bin/tar', ['-tzf', join(staging, 'package.tar.gz')], tarOptions);
    const expected = new Set(['salence']);
    for (const file of [...Object.keys(hashes), 'REVIEWER_MANIFEST.json']) {
      let path = `salence/${file}`; expected.add(path);
      while (path.includes('/')) { path = path.slice(0, path.lastIndexOf('/')); expected.add(path); }
    }
    const entries = listing.stdout.trim().split('\n').map((entry) => entry.replace(/\/$/, ''));
    if (new Set(entries).size !== entries.length || entries.length !== expected.size || entries.some((entry) => !expected.has(entry))) throw Error('Archive contains unexpected or missing paths.');
    await mkdir(dirname(output), { recursive: true });
    await copyFile(join(staging, 'package.tar.gz'), output, constants.COPYFILE_EXCL);
    const archive = await readFile(output);
    console.log(JSON.stringify({ artifact: output, bytes: archive.length, sha256: createHash('sha256').update(archive).digest('hex'), source_files: Object.keys(hashes).length, manifest: 'salence/REVIEWER_MANIFEST.json' }));
  } finally { await rm(staging, { recursive: true, force: true }); }
}
main().catch(() => { console.error('Reviewer packaging failed. Check the allowlisted source tree, /usr/bin/tar and a new output path; no private context was read.'); process.exitCode = 1; });

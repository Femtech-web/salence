import { open } from 'node:fs/promises';
import { resolve } from 'node:path';
import { redactSecrets } from '../src/local/redaction.js';
import { parseReviewTarget } from '../src/review/target.js';

// No networking, wallet imports or automatic upload. The prepared file must be
// reviewed by the operator because finite patterns cannot guarantee removal.
async function main() {
  const [kind, input, output] = process.argv.slice(2);
  if (!kind || !['javascript', 'typescript', 'github_workflow_yaml', 'npm_lockfile'].includes(kind) || !input || !output || resolve(input) === resolve(output)) throw new Error('arguments');
  const file = await open(input, 'r');
  let bytes: Buffer;
  try {
    const stat = await file.stat();
    if (!stat.isFile() || stat.size > 65536) throw new Error('input');
    // One extra byte detects a file growing past the cap after stat.
    bytes = Buffer.alloc(65537); let length = 0;
    while (length < bytes.length) {
      const read = await file.read(bytes, length, bytes.length - length, length);
      if (read.bytesRead === 0) break;
      length += read.bytesRead;
    }
    bytes = bytes.subarray(0, length);
  } finally { await file.close(); }
  const original = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  const { redacted, indicators } = redactSecrets(original);
  const envelope = kind === 'npm_lockfile' ? { kind, lockfile: JSON.parse(redacted) as unknown }
    : kind === 'github_workflow_yaml' ? { kind, yaml: redacted }
    : { kind: 'source_code', language: kind, code: redacted };
  const target = JSON.stringify(envelope);
  if (target.length > 32768) throw new Error('target size');
  parseReviewTarget(target);
  // Exclusive creation refuses overwrite, symlink destinations and same inode.
  const destination = await open(output, 'wx', 0o600);
  try { await destination.writeFile(JSON.stringify({ target }, null, 2) + '\n'); }
  finally { await destination.close(); }
  console.log(JSON.stringify({ output_created: true, indicators,
    limitation: 'Local pattern screening only. Review the prepared file before upload; unknown/encoded secrets may remain. No credential validity or exposure checked. Nothing uploaded.' }));
}
main().catch(() => { console.error('Preparation failed. Check kind, input text/budgets and a new output path. Source values are not logged.'); process.exitCode = 1; });

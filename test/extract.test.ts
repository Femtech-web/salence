import { test } from 'node:test';
import assert from 'node:assert/strict';
import { anchorCandidates } from '../src/review/question/extract.js';
import { createReviewer } from '../src/review/review.js';
import type { ChatModel, ModelConfig } from '../src/models/chat.js';
import type { Lookup } from '../src/advisories/osv.js';
import type { RegistryLookup } from '../src/advisories/registry.js';

const noAdvisories: Lookup = async () => ({ advisories: [], pages: [{ sha256: 'c'.repeat(64), bytes: 1 }], retrieved_at: '2026-11-21T00:00:00.000Z' });
const npmOnly: RegistryLookup = async () => ({ published: ['npm'], unavailable: false });
function reader(answer: unknown, calls: string[] = []): ModelConfig {
  const chat: ChatModel = async (r) => { calls.push(r.model); if (answer instanceof Error) throw answer; return JSON.stringify(answer); };
  return { chat, reviewer: 'test/reviewer', skeptic: 'test/skeptic', guard: null, reader: 'test/reader' };
}

test('only pairs that appear verbatim in the question survive', () => {
  const text = "need the GHSA for the jsonwebtoken 'none algorithm' issue. we're on 8.5.1. json.";
  const { kept, dropped } = anchorCandidates(text, [
    { name: 'jsonwebtoken', version: '8.5.1' }, { name: 'JsonWebToken', version: '8.5.1' },
    { name: 'jws', version: '3.2.2' }, { name: 'jsonwebtoken', version: '8.5' }, { name: 'jsonwebtoken', version: 'latest' },
  ]);
  assert.deepEqual(kept, [{ name: 'jsonwebtoken', version: '8.5.1' }]);
  assert.equal(dropped, 4);
});

test('an unusual phrasing is read by the model, verified on the registry and answered from OSV', async () => {
  const calls: string[] = [];
  const review = createReviewer(noAdvisories, { registry: npmOnly, models: reader({ packages: [{ name: 'jsonwebtoken', version: '8.5.1' }, { name: 'invented-lib', version: '1.0.0' }] }, calls) });
  const report = await review("need the GHSA for the jsonwebtoken 'none algorithm' issue for our SBOM exception. we're on 8.5.1.");
  assert.match(report.explanation!, /jsonwebtoken 8\.5\.1 is published on the npm registry, so it was checked as an npm package\. OSV lists no known advisories affecting jsonwebtoken 8\.5\.1 \(npm\)/);
  assert.deepEqual(report.target.reader, { status: 'extracted', model: 'test/reader', kept: 1, dropped_unanchored: 1, failure: null });
  assert.ok(report.coverage.checked.some((c) => c.startsWith('Package names in free text read by test/reader')));
  assert.deepEqual(calls, ['test/reader']);
});

test('the reader is skipped when the parser already found something, and its outage is labelled', async () => {
  const calls: string[] = [];
  await createReviewer(noAdvisories, { registry: npmOnly, models: reader({ packages: [] }, calls) })('Is lodash 4.17.21 vulnerable?');
  assert.deepEqual(calls, [], 'deterministic extraction needs no model');
  const down = await createReviewer(noAdvisories, { registry: npmOnly, models: reader(new Error('down')) })("we're on 8.5.1 of the token library. safe?");
  assert.equal((down.target.reader as { status: string }).status, 'unavailable');
  assert.match(down.explanation!, /nothing was reviewed/);
});

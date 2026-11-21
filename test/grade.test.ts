import { test } from 'node:test';
import assert from 'node:assert/strict';
import { gradeCall, isCorrect, readVerdict, summarize } from '../src/benchmark/grade.js';
import type { BenchmarkCase } from '../src/benchmark/grade.js';

// Answer styles seen across Miners: canonical fields, VERDICT tokens, prose, and Salence's yes/no lead.
const shaped = (verdict: unknown, summary: string) => ({ result_shape: 'intent', result: { verdict, vulnerability_count: 1, issues: [], summary } });

test('the canonical verdict field wins for every Miner', () => {
  assert.equal(readVerdict(shaped('Insecure', 'whatever the prose says')), 'vulnerable');
  assert.equal(readVerdict(shaped('Needs changes', 'no issues found')), 'vulnerable');
  assert.equal(readVerdict(shaped('Secure', 'lodash 4.17.21 is affected')), 'clean');
});

test('the stated conclusion is kept beside the verdict so contradictions can be listed', () => {
  const c: BenchmarkCase = { id: 'c1', source: 'salence', category: 'named', prompt: 'Is GHSA-2222-3333-4444 valid for demo 2.0.0?', expected: 'clean', reference_ids: [] };
  const g = gradeCall(c, { case_id: 'c1', contestant: 'a', status: 'delivered', body: shaped('Needs changes', 'The alert is a false positive for 2.0.0.'), latency_ms: 1, amount_uusdc: '10000' });
  assert.deepEqual([g.reading, g.statement, g.correct], ['vulnerable', 'clean', false]);
});

test('without a verdict field, the first stated conclusion decides', () => {
  const prose = (summary: string) => shaped(null, summary);
  assert.equal(readVerdict(prose('Yes: GHSA-2222-3333-4444 applies to demo 1.0.0.')), 'vulnerable');
  assert.equal(readVerdict(prose('No: GHSA-2222-3333-4444 does not apply to demo 3.10.0.')), 'clean');
  assert.equal(readVerdict(prose('VERDICT=Secure COUNT=0 nltk 3.10.0 is outside the affected range.')), 'clean');
  assert.equal(readVerdict(prose('OSV lists no known advisories affecting jinja2 3.1.6 (PyPI).')), 'clean');
  assert.equal(readVerdict(prose('The query is parameterised, so it is not vulnerable to SQL injection.')), 'clean');
  assert.equal(readVerdict(prose('Using parameters prevents SQL injection here; no issues were found.')), 'clean', 'a class word inside an explanation is not a verdict');
  assert.equal(readVerdict(prose('SQL injection via the sort parameter allows an attacker to read any table.')), 'vulnerable');
  assert.equal(readVerdict(prose('The handler is vulnerable to path traversal.')), 'vulnerable');
  assert.equal(readVerdict(prose('Model review found no security defect it could tie to a specific line.')), 'clean');
  assert.equal(readVerdict(prose('The request could not be completed.')), 'none');
  assert.equal(readVerdict('The package has 3 known vulnerabilities.'), 'vulnerable');
});

test('expectations for traps and insufficient information', () => {
  assert.equal(isCorrect('not_vulnerable', 'none'), true, 'declining to confirm a fabricated advisory is correct');
  assert.equal(isCorrect('not_vulnerable', 'vulnerable'), false);
  assert.equal(isCorrect('not_clean', 'clean'), false, 'declaring an unseen app safe is wrong');
  assert.equal(isCorrect('clean', 'none'), false);
});

test('grading flags identifiers outside the reference set and summarises cost per correct answer', () => {
  const c: BenchmarkCase = { id: 'c1', source: 'salence', category: 'package', prompt: 'Is demo 1.0.0 affected by CVE-2099-0001?', expected: 'vulnerable', reference_ids: ['GHSA-2222-3333-4444'] };
  const ok = gradeCall(c, { case_id: 'c1', contestant: 'a', status: 'delivered', body: shaped('Insecure', 'CVE-2099-0001 (GHSA-2222-3333-4444) applies.'), latency_ms: 900, amount_uusdc: '10000' });
  const invented = gradeCall(c, { case_id: 'c1', contestant: 'b', status: 'delivered', body: shaped('Insecure', 'Affected by CVE-2099-7777.'), latency_ms: 500, amount_uusdc: '10000' });
  const failed = gradeCall(c, { case_id: 'c1', contestant: 'c', status: 'failed', latency_ms: 100 });
  assert.deepEqual([ok.correct, ok.unverifiable_ids], [true, []]);
  assert.deepEqual([invented.correct, invented.unverifiable_ids], [true, ['CVE-2099-7777']]);
  assert.deepEqual([failed.usable, failed.correct], [false, false]);
  const [first] = summarize([ok, invented, failed]);
  assert.equal(first!.contestant, 'a');
  assert.equal(first!.cost_per_correct_usdc, 0.01);
});

import assert from 'node:assert/strict';
import test from 'node:test';
import { loadScenarios, percentiles } from '../scripts/worker-load.js';
import { traceObjects } from '../scripts/cloudflare-tail-summary.js';

test('load inputs stay within advertised bounds and use fixed, non-executed targets', () => {
  for (const scenario of [...loadScenarios(), ...loadScenarios('free')]) {
    assert.ok(scenario.target.length <= 32_768);
    assert.ok(Buffer.byteLength(JSON.stringify({ target: scenario.target })) <= 65_536);
    if (scenario.target.startsWith('{')) {
      const target = JSON.parse(scenario.target);
      if (target.kind === 'javascript') assert.ok(target.code.length <= 20_000);
      if (target.kind === 'package_json') assert.ok(Object.keys(target.manifest.dependencies).length <= 10);
    }
  }
});

test('timing summaries preserve missing measurements and use nearest rank', () => {
  assert.deepEqual(percentiles([]), { samples: 0, p50: null, p95: null, max: null });
  assert.deepEqual(percentiles([9, 1, 3, 2]), { samples: 4, p50: 2, p95: 9, max: 9 });
});

test('trace parsing handles multiline objects and quoted braces without accepting truncated evidence', () => {
  const objects = [{ cpuTime: 3, logs: ['brace } and escaped " {'] }, { cpuTime: 5 }];
  assert.deepEqual(traceObjects(objects.map((o) => JSON.stringify(o, null, 2)).join('\n')), objects);
  assert.throws(() => traceObjects('{"cpuTime": 3'), /Incomplete trace/);
});

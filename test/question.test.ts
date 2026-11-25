import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parseQuestion } from '../src/review/question/parse.js';
import { detectLanguage } from '../src/review/code/language.js';
import { assertGrounded } from '../src/review/question/answer.js';
import { createReviewer } from '../src/review/review.js';
import type { Lookup } from '../src/advisories/osv.js';
import type { ExploitationLookup } from '../src/advisories/exploitation.js';
import { createWorker } from '../src/worker.js';
import { ReviewError } from '../src/errors.js';

// Synthetic OSV-shaped fixtures and identifiers; never live advisory evidence.
function advisory(id: string, aliases: string[], fixed: string | string[] | null, ecosystem = 'npm') {
  const fixes = fixed === null ? [] : Array.isArray(fixed) ? fixed : [fixed];
  return {
    id, aliases, modified: '2026-01-01T00:00:00Z', summary: 'Synthetic prototype pollution for unit tests.',
    affected: [{ package: { name: 'fixture-package', ecosystem }, ranges: (fixes.length ? fixes : [null]).map((f) => ({ type: 'ECOSYSTEM', events: [{ introduced: '0' }, ...(f ? [{ fixed: f }] : [])] })) }],
    database_specific: { severity: 'HIGH', cwe_ids: ['CWE-1321'] },
  };
}
const page = { sha256: 'a'.repeat(64), bytes: 10 };
function lookupBy(byVersion: Record<string, ReturnType<typeof advisory>[]>): Lookup & { calls: string[] } {
  const calls: string[] = [];
  const fn = (async (target: Parameters<Lookup>[0]) => {
    calls.push(`${target.ecosystem}:${target.name}@${target.version}`);
    return { advisories: (byVersion[target.version] ?? []) as never, pages: [page], retrieved_at: '2026-11-21T00:00:00.000Z' };
  }) as unknown as Lookup & { calls: string[] };
  fn.calls = calls;
  return fn;
}
const kevListed: ExploitationLookup = async (cves) => ({
  records: cves.map((cve) => ({ cve, kev: { listed: true, catalog_version: 'synthetic-1', released_at: '2026-11-20T00:00:00Z', retrieved_at: '2026-11-21T00:00:00.000Z', date_added: '2026-11-01', required_action: 'Synthetic action.', ransomware_use: 'Unknown' },
    epss: { score: '0.123000', percentile: '0.800000', date: '2026-11-20' } })),
  pages: [page], retrieved_at: '2026-11-21T00:00:00.000Z',
});
const noContext: ExploitationLookup = async () => { throw new Error('exploitation context must not be called'); };

test('registry prefixes and Composer names are read as exact packages', () => {
  const pick = (text: string) => parseQuestion(text)!.packages.map((p) => [p.target.ecosystem, p.target.name, p.target.version]);
  assert.deepEqual(pick('symfony/http-kernel@4.4.0'), [['Packagist', 'symfony/http-kernel', '4.4.0']]);
  assert.deepEqual(pick('composer:Symfony/Http-Kernel@4.4.0'), [['Packagist', 'symfony/http-kernel', '4.4.0']]);
  assert.deepEqual(pick('packagist:guzzlehttp/guzzle@6.5.0'), [['Packagist', 'guzzlehttp/guzzle', '6.5.0']]);
  assert.deepEqual(pick('pypi:Django@3.2.0'), [['PyPI', 'django', '3.2.0']]);
  assert.deepEqual(pick('maven:org.apache.logging.log4j:log4j-core@2.14.1'), [['Maven', 'org.apache.logging.log4j:log4j-core', '2.14.1']]);
  assert.deepEqual(pick('gem:rack@2.0.1'), [['RubyGems', 'rack', '2.0.1']]);
  assert.deepEqual(pick('go:golang.org/x/text@v0.3.5'), [['Go', 'golang.org/x/text', 'v0.3.5']]);
  assert.deepEqual(pick('Is @babel/traverse@7.22.0 safe?'), [['npm', '@babel/traverse', '7.22.0']], 'a scoped npm name is not a Composer name');
});

test('package versions are read from the ways people actually ask', () => {
  const pick = (text: string) => parseQuestion(text)!.packages.map((p) => [p.target.ecosystem, p.target.name, p.target.version, p.basis]);
  assert.deepEqual(pick('Is lodash 4.17.15 vulnerable?'), [['npm', 'lodash', '4.17.15', 'known_package']]);
  assert.deepEqual(pick('Is left-pad@1.3.0 safe to use?'), [['npm', 'left-pad', '1.3.0', 'assumed']]);
  assert.deepEqual(pick('Our Python service pins django==3.2.0 and requests 2.19.0'), [['PyPI', 'django', '3.2.0', 'explicit'], ['PyPI', 'requests', '2.19.0', 'context']]);
  assert.deepEqual(pick('Check pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1 please'), [['Maven', 'org.apache.logging.log4j:log4j-core', '2.14.1', 'explicit']]);
  assert.deepEqual(pick('Does com.fasterxml.jackson.core:jackson-databind:2.9.8 have known issues?'), [['Maven', 'com.fasterxml.jackson.core:jackson-databind', '2.9.8', 'explicit']]);
  assert.deepEqual(pick('Is golang.org/x/net@v0.17.0 affected?'), [['Go', 'golang.org/x/net', 'v0.17.0', 'explicit']]);
  assert.deepEqual(pick('Is guzzlehttp/guzzle 6.5.5 safe?'), [['Packagist', 'guzzlehttp/guzzle', '6.5.5', 'explicit']]);
  assert.deepEqual(pick('Upgrade check: lodash@4.17.15.'), [['npm', 'lodash', '4.17.15', 'known_package']]);
});

test('runtimes, partial versions and unnamed ecosystems are not guessed into lookups', () => {
  const runtimes = parseQuestion('We run Python 3.11.4 and Node.js 18.0.0 on Ubuntu 22.04. Any concerns?')!;
  assert.equal(runtimes.packages.length, 0);
  const partial = parseQuestion('Is lodash 4.17 vulnerable?')!;
  assert.equal(partial.packages.length, 0);
  assert.ok(partial.notes.some((n) => n.includes('not an exact npm release')));
  const unknown = parseQuestion('Is foo-lib 2.3.4 vulnerable?')!;
  assert.equal(unknown.packages.length, 0);
  assert.deepEqual(unknown.unresolved, [{ name: 'foo-lib', version: '2.3.4' }], 'left for the registry check, not guessed');
});

test('code is separated from prose so code tokens never become package lookups', () => {
  const go = parseQuestion('Review this Go function for bugs: func div(a, b int) int { return a / b }')!;
  assert.equal(go.code?.language, 'go');
  assert.equal(go.packages.length, 0);
  const js = parseQuestion('Is this safe?\n```js\nif (a == 1) { eval(req.query.code); }\n```')!;
  assert.equal(js.code?.language, 'javascript');
  assert.equal(js.packages.length, 0);
  const manifest = parseQuestion('Audit these deps:\n```json\n{ "dependencies": { "express": "4.17.1", "minimist": "1.2.0", "left": "^1.0.0" } }\n```')!;
  assert.equal(manifest.code, null);
  assert.deepEqual(manifest.packages.map((p) => `${p.target.name}@${p.target.version}`), ['express@4.17.1', 'minimist@1.2.0']);
  const workflow = parseQuestion('Is this workflow safe?\non: pull_request_target\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n')!;
  assert.ok(workflow.workflow?.startsWith('on: pull_request_target'));
  assert.equal(detectLanguage('def run(cmd):\n    os.system(cmd)'), 'python');
  assert.equal(detectLanguage('pragma solidity ^0.8.0; contract A { }'), 'solidity');
});

test('CVE identifiers are normalized and a bare URL keeps the strict refusal', () => {
  assert.deepEqual(parseQuestion('Check CVE-2099-0001 and cve-2099-0002 for exploitation')!.cves, ['CVE-2099-0001', 'CVE-2099-0002']);
  assert.equal(parseQuestion('https://private.example/code'), null);
  assert.notEqual(parseQuestion('What should I send you?'), null);
});

test('a vulnerable version gets a direct answer with a re-checked upgrade', async () => {
  const lookup = lookupBy({ '1.0.0': [advisory('GHSA-2222-3333-4444', ['CVE-2099-0001'], '2.0.0')] });
  const report = await createReviewer(lookup, { exploitation: noContext })('Is fixture-package@1.0.0 vulnerable?');
  assert.equal(report.verdict, 'Needs changes');
  assert.deepEqual(report.issues, ['CVE-2099-0001']);
  assert.match(report.explanation!, /I read fixture-package as an npm package/);
  assert.match(report.explanation!, /fixture-package 1\.0\.0 \(npm\) is affected by 1 known advisory: CVE-2099-0001 \(high: Synthetic prototype pollution for unit tests\.; fixed in 2\.0\.0\)/);
  assert.match(report.explanation!, /Upgrade to 2\.0\.0 or later/);
  assert.deepEqual(lookup.calls, ['npm:fixture-package@1.0.0', 'npm:fixture-package@2.0.0']);
  assert.equal((report.target.packages as { upgrade: { kind: string } }[])[0]!.upgrade.kind, 'verified_clean');
});

test('the upgrade search follows reported fixes until OSV confirms a clean version', async () => {
  const lookup = lookupBy({
    '1.0.0': [advisory('GHSA-2222-3333-4444', [], '2.0.0')],
    '2.0.0': [advisory('GHSA-5555-6666-7777', [], '3.0.0')],
  });
  const report = await createReviewer(lookup, { exploitation: noContext })('Is fixture-package@1.0.0 ok in npm?');
  assert.match(report.explanation!, /Upgrade to 3\.0\.0 or later/);
  assert.deepEqual(lookup.calls, ['npm:fixture-package@1.0.0', 'npm:fixture-package@2.0.0', 'npm:fixture-package@3.0.0']);
});

test('an upgrade that is still affected, or no reported fix, is never recommended as safe', async () => {
  const still = await createReviewer(lookupBy({
    '1.0.0': [advisory('GHSA-2222-3333-4444', [], '2.0.0')],
    '2.0.0': [advisory('GHSA-5555-6666-7777', [], null)],
  }), { exploitation: noContext })('Is fixture-package@1.0.0 ok in npm?');
  assert.match(still.explanation!, /leads to 2\.0\.0, but OSV still lists 1 advisory group\(s\) for that version/);
  assert.doesNotMatch(still.explanation!, /Upgrade to/);
  const unfixed = await createReviewer(lookupBy({ '1.0.0': [advisory('GHSA-2222-3333-4444', [], null)] }), { exploitation: noContext })('npm package fixture-package@1.0.0?');
  assert.match(unfixed.explanation!, /No fixed release above 1\.0\.0 is reported for GHSA-2222-3333-4444/);
});

test('dotted PyPI versions get an upgrade on the same release line', async () => {
  const lookup = lookupBy({ '3.2.0': [advisory('PYSEC-2099-1', [], ['3.1.13', '3.2.5'], 'PyPI'), advisory('PYSEC-2099-2', [], ['3.2.2', '4.0.1'], 'PyPI')] });
  const report = await createReviewer(lookup, { exploitation: noContext })('Our Python app pins fixture-package==3.2.0');
  assert.match(report.explanation!, /Upgrade to 3\.2\.5 or later/);
  assert.deepEqual(lookup.calls, ['PyPI:fixture-package@3.2.0', 'PyPI:fixture-package@3.2.5']);
});

test('a failed upgrade lookup leaves the answer intact without a recommendation', async () => {
  let calls = 0;
  const flaky = (async (target: Parameters<Lookup>[0]) => {
    if (calls++ > 0) throw new ReviewError('source_unavailable', 'synthetic outage', 503);
    return { advisories: [advisory('GHSA-2222-3333-4444', [], '2.0.0')] as never, pages: [page], retrieved_at: '2026-11-21T00:00:00.000Z' };
  }) as unknown as Lookup;
  const report = await createReviewer(flaky, { exploitation: noContext })('Is fixture-package@1.0.0 vulnerable in npm?');
  assert.equal(report.verdict, 'Needs changes');
  assert.doesNotMatch(report.explanation!, /Upgrade to|still lists/);
});

test('a version with a complete, empty advisory list is Secure, and the answer says what was checked', async () => {
  const report = await createReviewer(lookupBy({}), { exploitation: noContext })('Is fixture-package@2.0.0 vulnerable in npm?');
  assert.equal(report.verdict, 'Secure');
  assert.equal(report.summary, 'OSV lists no known advisories affecting fixture-package 2.0.0 (npm).');
  assert.equal(report.vulnerability_count, 0);
  assert.match(report.explanation!, /OSV lists no known advisories affecting fixture-package 2\.0\.0 \(npm\)/);
  assert.match(report.explanation!, /does not prove it is safe/);
});

test('CVE questions report KEV and EPSS as different kinds of evidence', async () => {
  const report = await createReviewer(lookupBy({}), { exploitation: kevListed })('Is CVE-2099-0001 being exploited?');
  assert.equal(report.vulnerability_count, 1);
  assert.equal(report.risk_context?.length, 1);
  assert.match(report.explanation!, /CVE-2099-0001 is in CISA's Known Exploited Vulnerabilities catalog \(added 2026-11-01\)/);
  assert.match(report.explanation!, /exploitation activity in the next 30 days at 12\.3% \(2026-11-20\)/);
});

test('supported code gets located findings; other languages are declined honestly', async () => {
  const review = createReviewer(lookupBy({}), { exploitation: noContext });
  const js = await review('Review this handler:\n```js\nfunction run(req) { return eval(req.query.code); }\n```');
  assert.equal(js.verdict, 'Needs changes');
  assert.ok(js.findings.some((f) => f.id.startsWith('SOURCE-DYNAMIC-EVAL')));
  assert.match(js.explanation!, /line 1: dynamic eval \(CWE-95\)/);
  const go = await review('Review this Go function for bugs: func div(a, b int) int { return a / b }');
  assert.equal(go.verdict, null);
  assert.match(go.explanation!, /The Go code was not reviewed: no model review is configured/);
  const broken = await review('Is this ok?\n```js\nconst = ;\n```');
  assert.match(broken.explanation!, /could not be parsed for the deterministic rules/);
  const nothing = await review('Can you check my app for security problems?');
  assert.equal(nothing.verdict, null);
  assert.match(nothing.explanation!, /nothing was reviewed/);
});

test('an answer naming an identifier absent from its evidence is refused', () => {
  assert.throws(() => assertGrounded('Affected by CVE-2099-9999.', [], []), (e) => e instanceof ReviewError && e.code === 'ungrounded_answer');
  assert.doesNotThrow(() => assertGrounded('Asked about CVE-2099-9999.', [], ['CVE-2099-9999']));
});

test('the Worker answers a free-text question instead of refusing it', async () => {
  const worker = createWorker(lookupBy({}));
  const env = { MINER_PUBLIC_URL: 'https://miner.example', REVIEW_RATE_LIMITER: { limit: async () => ({ success: true }) } };
  const ask = (target: string) => worker.fetch(new Request('https://miner.example/review', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ target }) }), env);
  const answered = await ask('Is fixture-package@2.0.0 vulnerable in npm?');
  assert.equal(answered.status, 200);
  assert.match(((await answered.json()) as { summary: string }).summary, /no known advisories/);
  assert.equal((await ask('https://private.example/code')).status, 422);
});

test('an unnamed ecosystem is resolved from the registries and the answer says which one matched', async () => {
  const registry = (published: string[], unavailable = false) => async () => ({ published: published as never, unavailable });
  const ask = (published: string[], unavailable = false) => createReviewer(lookupBy({}), { exploitation: noContext, registry: registry(published, unavailable) })('tough-cookie 4.1.2 via our http client. prototype pollution risk?');
  const npm = await ask(['npm']);
  assert.match(npm.explanation!, /^The question names no ecosystem; tough-cookie 4\.1\.2 is published on the npm registry, so it was checked as an npm package\. OSV lists no known advisories affecting tough-cookie 4\.1\.2 \(npm\)/);
  assert.match((await ask([])).explanation!, /tough-cookie 4\.1\.2 is not published on npm or PyPI, so it was not looked up/);
  assert.match((await ask([], true)).explanation!, /tough-cookie 4\.1\.2 was not looked up: the question names no ecosystem and a registry check failed/);
  assert.match((await ask(['npm', 'PyPI'])).explanation!, /published on both npm and PyPI; it was checked as npm/);
});

test('inline code and described systems in prose are detected with a language hint', () => {
  const php = parseQuestion("php guestbook prints <?= $_POST['msg'] ?> into the page. quick fix?")!;
  assert.deepEqual([php.code?.language, php.code?.inline], ['php', true]);
  const java = parseQuestion('java: new FileInputStream("/var/app/docs/" + request.getParameter("doc")) then streamed to the client. json.')!;
  assert.deepEqual([java.code?.language, java.code?.inline], ['java', true]);
  assert.equal(parseQuestion('POST /api/otp/verify checks a 6-digit code, no attempt limit, codes valid 10 min.')!.code?.inline, true);
  const fenced = parseQuestion('Is this safe?\n```js\neval(req.query.code);\n```')!;
  assert.equal(fenced.code?.inline, false, 'fenced code keeps the file-level rules');
  assert.equal(parseQuestion('Is lodash 4.17.21 vulnerable?')!.code, null);
});

test('advisory excerpts and English words never become extra package lookups', () => {
  const q = parseQuestion('Scanner flags demo-ml==2.3.0 for GHSA-2222-3333-4444. Excerpt: "affects demo-ml 2.3.0 up to but not including 2.3.1". Real?')!;
  assert.deepEqual(q.packages.map((p) => `${p.target.name}@${p.target.version}`), ['demo-ml@2.3.0']);
  assert.deepEqual(q.unresolved, [], 'neither the excerpt repeat nor "including 2.3.1" is a new candidate');
});

test('code without fences and described weaknesses are recognised', () => {
  const ldap = parseQuestion('java sign-in:\n\nString filter = "(uid=" + name + ")";\nNamingEnumeration<SearchResult> r = ctx.search("dc=x", filter, c);')!;
  assert.deepEqual([ldap.code?.language, ldap.code?.inline], ['java', false]);
  const zip = parseQuestion('python unpack:\n\nwith zipfile.ZipFile(f) as z:\n    for m in z.namelist():\n        z.extract(m, out)')!;
  assert.equal(zip.code?.language, 'python');
  assert.equal(parseQuestion('our link preview fetches any user url server-side. how do we stop SSRF?')!.code?.inline, true);
  assert.equal(parseQuestion('what does SSRF stand for?')!.code, null, 'a definition question is not a described system');
  assert.equal(detectLanguage('def update\n  @user.update(params.require(:user).permit!)\nend'), 'ruby');
});

test('unanchored code lines and authentication weaknesses described in words are recognised', () => {
  const download = parseQuestion('Download link (boto3):\n\nkey = f"exports/{user.id}/{export_id}.csv"\nif not Export.query.filter_by(id=export_id).first():\n    abort(404)\nreturn redirect(url)')!;
  assert.deepEqual([download.code?.language, download.code?.inline], ['python', false]);
  assert.equal(parseQuestion('Are these pins vulnerable?\ndjango==3.2.0\nrequests==2.31.0')!.code, null, 'a requirements list is not code');
  assert.equal(parseQuestion('We moved to a new host.\nIt went well overall.')!.code, null);
  const reset = parseQuestion('Our password reset accepts a 4-digit code with no attempt limit and the code stays valid for an hour. Is that a problem?')!;
  assert.equal(reset.code?.inline, true);
  assert.equal(parseQuestion('Our service stores passwords in plain text. Is that acceptable?')!.code?.inline, true);
});

test('summary is a short headline that leads with the answer; the narrative is kept in explanation', async () => {
  const lookup = lookupBy({ '1.0.0': [advisory('GHSA-2222-3333-4444', ['CVE-2099-0001'], '2.0.0'), advisory('GHSA-5555-6666-7777', [], '2.0.0')] });
  const report = await createReviewer(lookup, { exploitation: noContext })('Is fixture-package@1.0.0 vulnerable in npm?');
  assert.equal(report.summary, 'fixture-package 1.0.0 (npm) is affected by 2 known advisories; the most severe is CVE-2099-0001 (high). Upgrade to 2.0.0 or later; OSV lists no advisories for it.');
  assert.ok(report.summary.length <= 480);
  assert.match(report.explanation!, /is affected by 2 known advisories: CVE-2099-0001 \(high: Synthetic prototype pollution/);
  const focused = await createReviewer(lookupBy({ '1.0.0': [advisory('GHSA-2222-3333-4444', ['CVE-2099-0001'], '2.0.0')] }), { exploitation: noContext })('Is GHSA-2222-3333-4444 valid for fixture-package@1.0.0 in npm?');
  assert.match(focused.summary, /^Yes: GHSA-2222-3333-4444 \(CVE-2099-0001\) applies to fixture-package 1\.0\.0 \(npm\) \(high; fixed in 2\.0\.0\)\. Upgrade to 2\.0\.0 or later/);
  assert.equal((await createReviewer(lookupBy({}), { exploitation: noContext })('Can you check my app?')).summary, 'Nothing was reviewed: send an exact package version, an advisory or CVE identifier, or code.');
});

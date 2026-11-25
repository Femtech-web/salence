import { createHash } from 'node:crypto';
import { valid } from 'semver';
import { packageSchema } from '../packages.js';
import type { Ecosystem, PackageTarget } from '../packages.js';
import { detectLanguage } from '../code/language.js';
import { checkMisconfigurations } from '../code/misconfig.js';
import type { CodeLanguage } from '../code/language.js';
import { advisoryIds } from '../contracts.js';

export type EcosystemBasis = 'explicit' | 'context' | 'known_package' | 'registry' | 'assumed';
export interface QuestionTarget {
  kind: 'question';
  // The original question, kept in memory for the optional reader model; never echoed into the report.
  text: string;
  sha256: string;
  bytes: number;
  packages: { target: PackageTarget; basis: EcosystemBasis }[];
  cves: string[];
  // Every advisory identifier the question names (GHSA, CVE, PYSEC and others).
  advisories: string[];
  // inline: code or a described system written inside prose; reviewed whole, without the file-level rules.
  code: { language: CodeLanguage; code: string; inline: boolean } | null;
  workflow: string | null;
  notes: string[];
  // Name and version pairs with no stated ecosystem, resolved later against the public registries.
  unresolved: { name: string; version: string }[];
}

export const MAX_QUESTION_PACKAGES = 5;
export const MAX_QUESTION_CVES = 5;

const cues: [Ecosystem, RegExp][] = [
  ['npm', /\b(?:npm|node\.?js|javascript|typescript|yarn|pnpm|package\.json)\b/i],
  ['PyPI', /\b(?:pypi|pip|python|requirements\.txt|poetry)\b/i],
  ['Maven', /\b(?:maven|gradle|java|kotlin|scala|pom\.xml)\b/i],
  ['crates.io', /\b(?:crates?(?:\.io)?|cargo|rust)\b/i],
  ['RubyGems', /\b(?:rubygems|gem|gemfile|ruby|bundler)\b/i],
  ['NuGet', /(?:\bnuget\b|\.net\b|\bdotnet\b|\bc#)/i],
  ['Packagist', /\b(?:composer|packagist|php)\b/i],
  ['Go', /\b(?:golang|go\s+modules?|go\.mod)\b/i],
];
const languageEcosystem: Partial<Record<CodeLanguage, Ecosystem>> = { javascript: 'npm', typescript: 'npm', python: 'PyPI', java: 'Maven', ruby: 'RubyGems', rust: 'crates.io', php: 'Packagist', go: 'Go', csharp: 'NuGet' };

// Well-known names whose ecosystem is clear enough to beat the npm default.
const known: Record<string, Ecosystem> = Object.fromEntries([
  ...['django', 'flask', 'requests', 'urllib3', 'numpy', 'pandas', 'jinja2', 'pyyaml', 'pillow', 'werkzeug', 'cryptography', 'paramiko', 'fastapi', 'sqlalchemy', 'aiohttp', 'tornado', 'scrapy', 'setuptools', 'certifi', 'idna'].map((n) => [n, 'PyPI']),
  ...['rails', 'rack', 'nokogiri', 'devise', 'actionpack', 'activerecord', 'activesupport', 'puma', 'sinatra'].map((n) => [n, 'RubyGems']),
  ...['tokio', 'serde', 'hyper', 'actix-web', 'smallvec'].map((n) => [n, 'crates.io']),
  ...['newtonsoft.json', 'system.text.json', 'log4net'].map((n) => [n, 'NuGet']),
  ...['lodash', 'express', 'axios', 'minimist', 'moment', 'jquery', 'react', 'next', 'ws', 'node-fetch', 'jsonwebtoken', 'handlebars', 'underscore', 'marked', 'follow-redirects', 'semver', 'qs', 'tar', 'xml2js', 'ejs', 'vm2'].map((n) => [n, 'npm']),
]);

const stopwords = new Set(['python', 'node', 'nodejs', 'node.js', 'java', 'go', 'golang', 'ruby', 'php', 'rust', 'kotlin', 'scala', 'typescript', 'javascript', 'npm', 'pip', 'maven', 'gradle', 'cargo', 'nuget', 'composer', 'net', '.net', 'dotnet',
  'version', 'versions', 'ver', 'release', 'patch', 'build', 'v', 'to', 'from', 'at', 'in', 'on', 'is', 'was', 'of', 'and', 'or', 'than', 'before', 'after', 'since', 'below', 'above', 'upgrade', 'upgraded', 'downgrade', 'using', 'use', 'with', 'fixed', 'introduced', 'affected', 'between', 'through', 'until',
  'including', 'excluding', 'not', 'but', 'up', 'prior', 'later', 'earlier', 'under', 'over', 'for', 'by', 'via', 'without', 'then', 'the', 'a', 'an', 'our', 'we', 'it', 'its', 'this', 'that', 'are', 'were', 'be', 'pinned', 'pins', 'pin', 'running', 'runs', 'run', 'uses', 'bumped', 'bump', 'releases', 'patches', 'fixes', 'fix', 'affects', 'affecting', 'rc', 'beta', 'alpha', 'lts',
  'ubuntu', 'debian', 'windows', 'macos', 'linux', 'android', 'ios', 'chrome', 'firefox', 'kernel', 'openssl', 'tls', 'ssl', 'http', 'https', 'cve', 'cvss', 'iso', 'ipv4', 'ipv6', 'epss', 'kev', 'pypi', 'crates', 'gem', 'gems']);

const purlTypes: Record<string, Ecosystem> = { npm: 'npm', pypi: 'PyPI', maven: 'Maven', golang: 'Go', cargo: 'crates.io', nuget: 'NuGet', gem: 'RubyGems', composer: 'Packagist' };
// Registry prefixes people and agents write in front of a package, as in `composer:vendor/package@1.2.3`.
const prefixTypes: Record<string, Ecosystem> = { ...purlTypes, pip: 'PyPI', go: 'Go', crates: 'crates.io', 'crates.io': 'crates.io', rubygems: 'RubyGems', packagist: 'Packagist' };
const requirementLine = /^\s*([A-Za-z0-9][\w.-]*)\s*==\s*(\d[\w.!+-]*)\s*(?:#.*)?$/;
const manifestDependency = /"((?:@[a-z0-9][\w.-]*\/)?[a-z0-9][\w.-]*)"\s*:\s*"(\d+\.\d+\.\d+[\w.+-]*)"/g;

function trimVersion(version: string): string {
  return version.replace(/[.,;:)!?'"`\]]+$/, '');
}

function contextEcosystem(text: string): Ecosystem | null {
  const matched = cues.filter(([, cue]) => cue.test(text)).map(([ecosystem]) => ecosystem);
  return matched.length === 1 ? matched[0]! : null;
}

const codeStart = /(?:^|\n|:[ \t]+)[ \t]*(?=with\s+[\w.]+\(|for\s+\w+\s+in\s|[A-Z]\w*(?:<[^>\n]*>)?\s+\w+\s*=\s*\S|(?:async\s+)?function\b|const\s|let\s|var\s|import\s|require\s*\(|def\s|func\s|fn\s|class\s|public\s|private\s|#include|<\?php|pragma\s+solidity|contract\s|app\.(?:get|post|put|use)\s*\(|router\.\w+\s*\(|SELECT\s|module\.exports)/;

// Unfenced code with no keyword to anchor on, such as `key = f"..."` followed by `if not ...:`: two consecutive
// code-shaped lines. `==` is excluded so a requirements list is not read as code.
const CODE_LINE = /^[ \t]*(?:[A-Za-z_$][\w.$]*(?:\[[^\]\n]*\])?[ \t]*[-+*/|&]?=(?!=)[ \t]*\S|(?:if|elif|while)\b.*:[ \t]*$|(?:else|try|finally):[ \t]*$|except\b.*:[ \t]*$|return\b|raise\b|throw\b|[\w.$]+\(.*\)[ \t]*;?[ \t]*$|[{}][ \t]*$)/;

function codeRun(text: string): { index: number } | null {
  const lines = text.split('\n');
  let offset = 0;
  for (let i = 0; i < lines.length; i++) {
    const next = lines.slice(i + 1).find((l) => l.trim());
    if (CODE_LINE.test(lines[i]!) && next !== undefined && CODE_LINE.test(next)) return { index: offset };
    offset += lines[i]!.length + 1;
  }
  return null;
}

function extractCode(text: string, notes: string[]): { code: string; tag: string; raw: string } | null {
  const fenced = [...text.matchAll(/```[ \t]*([\w+#.-]*)[^\n]*\n([\s\S]*?)```/g)].filter((m) => m[2]!.trim());
  if (fenced.length) {
    if (fenced.length > 1) notes.push('Only the first code block was analyzed.');
    return { code: fenced[0]![2]!.trim(), tag: fenced[0]![1] ?? '', raw: fenced[0]![0] };
  }
  const workflowStart = /^(?:name|on):/m.exec(text);
  if (workflowStart && /^jobs:/m.test(text)) return { code: text.slice(workflowStart.index).trim(), tag: 'yaml', raw: text.slice(workflowStart.index) };
  const start = codeStart.exec(text) ?? codeRun(text);
  if (!start) return null;
  const raw = text.slice(start.index);
  const code = raw.replace(/^:?\s*/, '').trim();
  return /[{}();=]/.test(code) ? { code, tag: '', raw } : null;
}

const INLINE_CODE = /<\?=|<\?php|\$_(?:GET|POST|REQUEST|COOKIE)\b|\brequest\.(?:args|form|values|getParameter|query|params|body|GET|POST)\b|\breq\.(?:query|params|body|headers)\b|\bnew\s+[A-Z]\w*\s*\(|\b(?:eval|exec|system|popen|unserialize|pickle\.loads|yaml\.load|render_template_string|innerHTML|dangerouslySetInnerHTML)\b|\bSELECT\s.+\sFROM\s|\b(?:GET|POST|PUT|PATCH|DELETE)\s+\/[\w/{}:.-]+/;
const PROSE_LANGUAGE: [CodeLanguage, RegExp][] = [
  ['php', /\bphp\b|<\?=|<\?php|\$_(?:GET|POST)/i], ['java', /\bjava\b|\bspring\b|getParameter/i], ['python', /\bpython\b|\bflask\b|\bdjango\b|\bpickle\b/i],
  ['javascript', /\bnode(?:\.?js)?\b|\bexpress\b|\bjavascript\b|\breq\./i], ['go', /\bgolang\b|\bgo\s+(?:service|handler|code)\b/i], ['ruby', /\brails\b|\bruby\b/i],
];

// Code or a described system written inside prose, such as `<?= $_POST['msg'] ?>` or "POST /api/otp/verify ...".
// A question that names a weakness about its own system ("fetches any user url server-side ... SSRF") is a described system.
const DESCRIBED_WEAKNESS = new RegExp(`\\b(?:${[
  /ssrf|xss|csrf|idor|sql\s*injection|sqli|path\s*traversal|zip\s*slip|directory\s*traversal|deserializ\w*|xxe|ldap\s*injection|command\s*injection/,
  /open\s*redirect|prompt\s*injection|brute[\s-]?force|rate[\s-]?limit\w*|mass\s*assignment|race\s*condition|privilege\s*escalation|session\s*fixation/,
  // Authentication and secret handling described in words rather than named.
  /no\s+(?:attempt|retry|login|guess)\s+limits?|(?:unlimited|unthrottled)\s+(?:attempts|tries|retries|guesses)|\d[\s-]?digit\s+(?:code|pin|otp|token)/,
  /(?:never|doesn'?t|does\s+not)\s+expires?|plain[\s-]?text\s+passwords?|passwords?\s+(?:are\s+|is\s+)?(?:stored\s+)?in\s+plain[\s-]?text|hard[\s-]?coded\s+(?:secrets?|keys?|passwords?|credentials?|tokens?)/,
  /(?:md5|sha-?1|unsalted)\s+(?:hash(?:es|ed|ing)?\s+)?(?:for\s+)?passwords?|without\s+(?:any\s+)?(?:auth\w*|authori[sz]ation)\s+checks?/,
  // Insecure settings described in words.
  /(?:disabl\w*|skip\w*|turn\w*\s+off|ignor\w*)\s+(?:the\s+)?(?:ssl|tls|https|certificate|cert|hostname)\s+(?:verification|validation|checks?|errors?)/,
  /public(?:ly)?\s+(?:readable|writable|accessible|read|write)|(?:anyone|everyone|anonymous\s+users?)\s+(?:can\s+)?(?:read|write|list|access|download)/,
  /debug\s+mode\s+(?:on|enabled|in\s+production)|runs?\s+as\s+root|running\s+as\s+root|privileged\s+(?:mode|containers?)|default\s+(?:admin\s+)?(?:passwords?|credentials?)/,
  /(?:api\s+keys?|secrets?|tokens?|credentials?|passwords?)\s+(?:stored\s+)?in\s+(?:the\s+)?(?:front[\s-]?end|client|browser|localstorage|local\s+storage|git|repo(?:sitory)?|source\s+code)/,
  /world[\s-]?writable|wildcard\s+(?:cors|origins?)|allow\s+all\s+origins|alg(?:orithm)?\s*[:=]?\s*["']?none/,
].map((part) => part.source).join('|')})\\b`, 'i');
const SYSTEM_WORDS = /\b(?:our|we|my|user|users|endpoint|api|service|server|app|feature|upload|fetch\w*|login|form|page|route|handler|production|prod|bucket|policy|cluster|container|database|deploy\w*|config\w*|firewall|client)\b/i;

function inlineCode(text: string): { language: CodeLanguage; code: string; inline: true } | null {
  if (!INLINE_CODE.test(text) && !checkMisconfigurations(text).length && !(DESCRIBED_WEAKNESS.test(text) && SYSTEM_WORDS.test(text))) return null;
  const language = PROSE_LANGUAGE.find(([, cue]) => cue.test(text))?.[0] ?? detectLanguage(text);
  return { language, code: text.trim(), inline: true };
}

function isManifest(block: string): boolean {
  if (/"(?:dev|optional)?[dD]ependencies"\s*:/.test(block)) return true;
  const lines = block.split('\n').map((l) => l.trim()).filter((l) => l && !l.startsWith('#'));
  return lines.length > 0 && lines.every((l) => requirementLine.test(l));
}

function addPackage(found: Map<string, QuestionTarget['packages'][number]>, notes: string[], ecosystem: Ecosystem, name: string, rawVersion: string, basis: EcosystemBasis) {
  const version = trimVersion(rawVersion);
  if ((ecosystem === 'npm' || ecosystem === 'crates.io') && valid(version) !== version) {
    notes.push(`${name} ${version} is not an exact ${ecosystem} release version, so it was not looked up. Supply a full version such as 1.2.3.`);
    return;
  }
  const parsed = packageSchema.safeParse({ ecosystem, name, version });
  if (!parsed.success) {
    notes.push(`${name} ${version} is not a valid exact ${ecosystem} package version, so it was not looked up.`);
    return;
  }
  const key = `${parsed.data.ecosystem}:${parsed.data.name}@${parsed.data.version}`;
  if (!found.has(key)) found.set(key, { target: parsed.data, basis });
}

// Returns null only for a single unreadable token, such as a bare URL, which keeps the strict 422 path.
export function parseQuestion(text: string): QuestionTarget | null {
  const notes: string[] = [];
  const unresolved: QuestionTarget['unresolved'] = [];
  const found = new Map<string, QuestionTarget['packages'][number]>();

  const extracted = extractCode(text, notes);
  const manifest = extracted && isManifest(extracted.code) ? extracted.code : null;
  let code: QuestionTarget['code'] = null;
  let workflow: string | null = null;
  if (extracted && !manifest) {
    if (/^on:/m.test(extracted.code) && /^jobs:/m.test(extracted.code)) workflow = extracted.code;
    else {
      const detected = detectLanguage(extracted.code, extracted.tag);
      // Ambiguous code falls back to the language the question itself names ("java sign-in:").
      const hinted = detected === 'unknown' ? PROSE_LANGUAGE.find(([, cue]) => cue.test(text.replace(extracted.raw, ' ')))?.[0] : undefined;
      code = { language: hinted ?? detected, code: extracted.code, inline: false };
    }
  }
  if (!extracted) code = inlineCode(text);
  // Package patterns read the prose only, so code such as `a == 1` is never looked up.
  const prose = extracted ? text.replace(extracted.raw, ' ') : text;
  const context = contextEcosystem(prose) ?? (code ? languageEcosystem[code.language] ?? null : null);
  const infer = (name: string): [Ecosystem, EcosystemBasis] => {
    if (context) return [context, 'context'];
    const hint = known[name.toLowerCase()];
    return hint ? [hint, 'known_package'] : ['npm', 'assumed'];
  };

  if (manifest) {
    for (const m of manifest.matchAll(manifestDependency)) addPackage(found, notes, 'npm', m[1]!, m[2]!, 'context');
    for (const line of manifest.split('\n')) {
      const m = requirementLine.exec(line);
      if (m) addPackage(found, notes, 'PyPI', m[1]!, m[2]!, 'explicit');
    }
  }

  const taken: [number, number][] = [];
  const claim = (m: RegExpMatchArray) => { taken.push([m.index!, m.index! + m[0].length]); };
  const overlaps = (m: RegExpMatchArray) => taken.some(([a, b]) => m.index! < b && m.index! + m[0].length > a);

  for (const m of prose.matchAll(/\bpkg:(npm|pypi|maven|golang|cargo|nuget|gem|composer)\/([^\s@]+)@([^\s?#,;)]+)/gi)) {
    const ecosystem = purlTypes[m[1]!.toLowerCase()]!;
    let name = decodeURIComponent(m[2]!);
    if (ecosystem === 'Maven') name = name.replace('/', ':');
    claim(m); addPackage(found, notes, ecosystem, name, m[3]!, 'explicit');
  }
  for (const m of prose.matchAll(/\bnpm:((?:@[a-z0-9][\w.-]*\/)?[a-z0-9][\w.-]*)@(\S+)/g)) {
    if (overlaps(m)) continue;
    claim(m); addPackage(found, notes, 'npm', m[1]!, m[2]!, 'explicit');
  }
  for (const m of prose.matchAll(/\b(pypi|pip|maven|golang|go|cargo|crates(?:\.io)?|nuget|gem|rubygems|composer|packagist):([^\s@]+)@([^\s?#,;)]+)/gi)) {
    if (overlaps(m)) continue;
    const ecosystem = prefixTypes[m[1]!.toLowerCase()]!;
    claim(m); addPackage(found, notes, ecosystem, ecosystem === 'PyPI' || ecosystem === 'NuGet' || ecosystem === 'Maven' ? m[2]! : m[2]!.toLowerCase(), m[3]!, 'explicit');
  }
  for (const m of prose.matchAll(/\b([A-Za-z0-9][\w-]*(?:\.[\w-]+)+):([\w.-]+):(\d[\w.-]*)/g)) {
    if (overlaps(m)) continue;
    claim(m); addPackage(found, notes, 'Maven', `${m[1]}:${m[2]}`, m[3]!, 'explicit');
  }
  for (const m of prose.matchAll(/\b([A-Za-z0-9][\w.-]*)\s*==\s*(\d[\w.!+-]*)/g)) {
    if (overlaps(m)) continue;
    claim(m); addPackage(found, notes, 'PyPI', m[1]!, m[2]!, 'explicit');
  }
  for (const m of prose.matchAll(/\b([a-z0-9][a-z0-9.-]*\.[a-z]{2,}(?:\/[\w.~-]+)+)@(v\d+\.\d+\.\d+[\w.+-]*)/g)) {
    if (overlaps(m)) continue;
    claim(m); addPackage(found, notes, 'Go', m[1]!, m[2]!, 'explicit');
  }
  // vendor/package@1.2.3 with no domain in the vendor is Composer's naming scheme.
  for (const m of prose.matchAll(/(?:^|[\s(`'"])([A-Za-z0-9][\w-]*\/[A-Za-z0-9][\w.-]*)@(v?\d+(?:\.\d+)+[\w.+-]*)/g)) {
    if (overlaps(m)) continue;
    claim(m); addPackage(found, notes, 'Packagist', m[1]!.toLowerCase(), m[2]!.replace(/^v/, ''), 'explicit');
  }
  for (const m of prose.matchAll(/(?:^|[\s(`'"])((?:@[a-z0-9][\w.-]*\/)?[A-Za-z0-9][\w.-]*)@(v?\d+(?:\.\d+)*[\w.+-]*)/g)) {
    if (overlaps(m)) continue;
    claim(m);
    const [ecosystem, basis] = infer(m[1]!);
    addPackage(found, notes, ecosystem, m[1]!, m[2]!, basis);
  }
  for (const m of prose.matchAll(/(?:^|[\s(`'"])([A-Za-z][\w.-]*(?:\/[\w.-]+)?)\s+(?:version\s+|v(?=\d))?(\d+\.\d+(?:\.\d+)?(?:[-+][\w.]+)?)(?![\w.]*\d)/g)) {
    if (overlaps(m)) continue;
    const name = m[1]!;
    if (stopwords.has(name.toLowerCase())) continue;
    claim(m);
    // vendor/package without a domain is Composer's naming scheme.
    if (name.includes('/') && !name.split('/')[0]!.includes('.')) { addPackage(found, notes, 'Packagist', name.toLowerCase(), m[2]!, 'explicit'); continue; }
    if (!context && !known[name.toLowerCase()]) {
      const duplicate = [...found.values()].some((p) => p.target.name.toLowerCase() === name.toLowerCase() && p.target.version === m[2]);
      if (!duplicate && !unresolved.some((u) => u.name === name && u.version === m[2])) unresolved.push({ name, version: m[2]! });
      continue;
    }
    const [ecosystem, basis] = infer(name);
    addPackage(found, notes, ecosystem, ecosystem === 'PyPI' || ecosystem === 'NuGet' ? name : name.toLowerCase(), m[2]!, basis);
  }

  const packages = [...found.values()];
  if (packages.length > MAX_QUESTION_PACKAGES) notes.push(`Only the first ${MAX_QUESTION_PACKAGES} of ${packages.length} package versions were looked up.`);
  const cves = [...new Set([...text.matchAll(/\bCVE-\d{4}-\d{4,}\b/gi)].map((m) => m[0].toUpperCase()))];
  if (cves.length > MAX_QUESTION_CVES) notes.push(`Only the first ${MAX_QUESTION_CVES} of ${cves.length} CVE identifiers were checked.`);

  const empty = !packages.length && !unresolved.length && !cves.length && !code && !workflow;
  if (empty && !/\s/.test(text.trim())) return null;
  return {
    kind: 'question',
    text,
    sha256: createHash('sha256').update(text).digest('hex'),
    bytes: Buffer.byteLength(text),
    packages: packages.slice(0, MAX_QUESTION_PACKAGES),
    cves: cves.slice(0, MAX_QUESTION_CVES),
    advisories: [...new Set([...cves, ...advisoryIds(text.replace(/\bghsa-/gi, 'GHSA-'))])].slice(0, MAX_QUESTION_CVES),
    code, workflow,
    notes: [...new Set(notes)],
    unresolved: unresolved.slice(0, MAX_QUESTION_PACKAGES),
  };
}

export type CodeLanguage = 'javascript' | 'typescript' | 'python' | 'go' | 'java' | 'c' | 'php' | 'ruby' | 'rust' | 'solidity' | 'csharp' | 'sql' | 'shell' | 'unknown';

export const LANGUAGE_NAMES: Record<CodeLanguage, string> = {
  javascript: 'JavaScript', typescript: 'TypeScript', python: 'Python', go: 'Go', java: 'Java', c: 'C/C++', php: 'PHP',
  ruby: 'Ruby', rust: 'Rust', solidity: 'Solidity', csharp: 'C#', sql: 'SQL', shell: 'shell', unknown: 'supplied',
};

const FENCE_TAGS: Record<string, CodeLanguage> = {
  js: 'javascript', javascript: 'javascript', node: 'javascript', jsx: 'javascript', mjs: 'javascript', ts: 'typescript', typescript: 'typescript', tsx: 'typescript',
  py: 'python', python: 'python', go: 'go', golang: 'go', java: 'java', c: 'c', cpp: 'c', 'c++': 'c', h: 'c', php: 'php', rb: 'ruby', ruby: 'ruby', rs: 'rust', rust: 'rust',
  sol: 'solidity', solidity: 'solidity', cs: 'csharp', csharp: 'csharp', 'c#': 'csharp', sql: 'sql', sh: 'shell', bash: 'shell', shell: 'shell', zsh: 'shell',
};

// A fence tag wins; otherwise the first distinctive construct decides. Order matters: specific before generic.
export function detectLanguage(code: string, tag = ''): CodeLanguage {
  const tagged = FENCE_TAGS[tag.toLowerCase()];
  if (tagged) return tagged;
  const braces = /[;{}]/.test(code);
  if (/pragma\s+solidity|\bcontract\s+\w+\s*(?:is\s+[\w, ]+)?\{/.test(code)) return 'solidity';
  if (/<\?php/.test(code)) return 'php';
  if (/#include\s*[<"]/.test(code)) return 'c';
  if (/\bfunc\s+(?:\(\w+\s+\*?\w+\)\s*)?\w+\s*\(/.test(code)) return 'go';
  if (/\bfn\s+\w+\s*[<(]|\blet\s+mut\b|\bimpl\b/.test(code)) return 'rust';
  if (/^\s*def\s+\w+\s*\(.*\)\s*(?:->\s*[\w[\], .]+)?:/m.test(code)) return 'python';
  if (/^\s*(?:from\s+[\w.]+\s+)?import\s+[\w.]+\s*$/m.test(code) && !braces) return 'python';
  if (/^\s*(?:with\s+.+\s+as\s+\w+|for\s+\w+(?:,\s*\w+)*\s+in\s+.+|if\s+.+|elif\s+.+)\s*:\s*$/m.test(code) && !braces) return 'python';
  // Braces alone do not rule Python out: f-strings and dict literals use them, `if not ...:` is Python-only.
  if (/^\s*(?:el)?if\s+not\s+.+:\s*$/m.test(code) || (/\bf(["'])[^"'\n]*\{[^}\n]+\}[^"'\n]*\1/.test(code) && !/;\s*$/m.test(code))) return 'python';
  if (/\b(?:public|private|protected)\s+(?:static\s+)?(?:final\s+)?(?:class|void|[A-Z]\w*(?:<[^>]*>)?)\s+\w+/.test(code)) return /\busing\s+System\b|\bnamespace\s+\w/.test(code) ? 'csharp' : 'java';
  if (/^\s*(?:SELECT|INSERT|UPDATE|DELETE|CREATE)\b/i.test(code) && !/[{}]/.test(code)) return 'sql';
  if (/^\s*(?:final\s+)?[A-Z]\w*(?:<[^>\n]*>)?(?:\[\])?\s+\w+\s*=\s*.+;\s*$/m.test(code) && !/\b(?:const|let|var)\s/.test(code)) return 'java';
  if (/^\s*(?:#!\/bin\/(?:ba)?sh|(?:sudo\s+)?(?:curl|wget|chmod|rm|echo)\s)/m.test(code) && !braces) return 'shell';
  if (/\bparams\.require\(|\.permit!?\b|\bdo\s*\|\w+(?:,\s*\w+)*\||\bbefore_action\b/.test(code) || (/^\s*def\s+\w+/m.test(code) && /^\s*end\s*$/m.test(code))) return 'ruby';
  if (/\b(?:interface\s+\w+\s*\{|type\s+\w+\s*=|:\s*(?:string|number|boolean|any|unknown)\b)/.test(code)) return 'typescript';
  if (/\b(?:const|let|var|function|require\s*\(|module\.exports|async\s+function|document\.|app\.(?:get|post|put|use)\s*\()|=>/.test(code)) return 'javascript';
  return 'unknown';
}

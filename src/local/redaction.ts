export interface SecretIndicator { rule_id: string; line: number; column: number; confidence: 'pattern_match'; }

// Local only. Values and value hashes never enter the report. Patterns identify
// possible secrets, not live credentials, privilege, exposure or compromise.
export function redactSecrets(text: string): { redacted: string; indicators: SecretIndicator[] } {
  if (Buffer.byteLength(text) > 65536 || text.includes('\0')) throw new Error('Input must be text at most 65536 bytes.');
  const spans: { start: number; end: number; rule: string }[] = [];
  const patterns: [string, RegExp][] = [
    ['SECRET-GITHUB-TOKEN', /\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{40,255})\b/g],
    ['SECRET-PRIVATE-KEY', /-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----/g],
    ['SECRET-BEARER', /\bBearer[ \t]+([A-Za-z0-9_.~+\/-]{16,}={0,2})/gi],
    ['SECRET-ASSIGNMENT', /(?:["']?\b(?:[a-z0-9_]{0,80}(?:api[_-]?(?:key|token)|access[_-]?(?:token|key(?:[_-]?id)?)|auth[_-]?token|secret|password|private[_-]?key))["']?)[ \t]*[:=][ \t]*(?:"((?:\\[^\r\n]|[^"\\\r\n]){8,})"|'((?:\\[^\r\n]|[^'\\\r\n]){8,})'|([^\s"'`,;}{]{8,}))/gi],
  ];
  for (const [rule, pattern] of patterns) for (const match of text.matchAll(pattern)) {
    const captured = match.slice(1).find((part) => part !== undefined);
    const value = captured ?? match[0];
    if (value.startsWith('${{') || value.startsWith('${') || value.startsWith('process.env.') || value === '[REDACTED]') continue;
    const start = match.index + (captured !== undefined ? match[0].lastIndexOf(value) : 0);
    spans.push({ start, end: start + value.length, rule });
  }
  // Union overlapping matches so replacement cannot leave a token suffix behind.
  spans.sort((a, b) => a.start - b.start || b.end - a.end);
  const merged: typeof spans = [];
  for (const span of spans) {
    const last = merged.at(-1);
    if (last && span.start < last.end) last.end = Math.max(last.end, span.end);
    else merged.push({ ...span });
  }
  const indicators = merged.map((span) => {
    const prefix = text.slice(0, span.start); const lines = prefix.split('\n');
    return { rule_id: span.rule, line: lines.length, column: lines.at(-1)!.length + 1, confidence: 'pattern_match' as const };
  });
  let redacted = text;
  for (const span of merged.toReversed()) redacted = redacted.slice(0, span.start) + '[REDACTED]' + redacted.slice(span.end);
  return { redacted, indicators };
}

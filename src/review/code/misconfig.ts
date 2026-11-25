import type { Finding } from '../contracts.js';

// Well-known insecure settings, matched line by line in any language and in prose that quotes them. A match is a risk
// indicator tied to its exact line; it never depends on a model.
interface Rule {
  id: string; cwe: string; severity: Finding['severity']; title: string; remediation: string;
  line: RegExp;
  // Further context the whole text must show before the line counts.
  needs?: RegExp;
  skip?: RegExp;
}

const RULES: Rule[] = [
  { id: 'CFG-JWT-UNVERIFIED', cwe: 'CWE-347', severity: 'high', title: 'JWT signature not verified',
    line: /\balgorithms?\s*[=:]\s*\[?\s*["']none["']|verify_signature["']?\s*:\s*False|\bjwt\.decode\([^)\n]*verify\s*=\s*False/i,
    remediation: 'Verify every token signature with an explicit allowlist of algorithms and the expected key; never accept "none".' },
  { id: 'CFG-TLS-VERIFY-OFF', cwe: 'CWE-295', severity: 'high', title: 'TLS certificate verification disabled',
    line: /\bverify\s*=\s*False\b|\brejectUnauthorized\s*["']?\s*[:=]\s*false\b|\bInsecureSkipVerify\s*:\s*true\b|CURLOPT_SSL_VERIFY(?:PEER|HOST)\s*,\s*(?:false|0)\b|_create_unverified_context|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']?0|\bssl\.CERT_NONE\b|\bcheck_hostname\s*=\s*False\b|ServerCertificateValidationCallback\s*=[^;\n]*=>\s*true/,
    skip: /\bjwt\b/i,
    remediation: 'Keep certificate and hostname verification on, and trust the specific CA you need instead of accepting any certificate.' },
  { id: 'CFG-DEBUG-EXPOSED', cwe: 'CWE-489', severity: 'high', title: 'debug mode enabled on a network-facing server',
    line: /\.run\([^)\n]*debug\s*=\s*True/, needs: /0\.0\.0\.0/,
    remediation: 'Turn debug mode off outside local development; an exposed interactive debugger lets anyone who reaches it run code.' },
  { id: 'CFG-DEBUG-ON', cwe: 'CWE-489', severity: 'medium', title: 'debug mode enabled',
    line: /\.run\([^)\n]*debug\s*=\s*True|^\s*DEBUG\s*=\s*True\b|\bapp\.debug\s*=\s*True\b/,
    remediation: 'Turn debug mode off in production; it exposes stack traces, settings and internal state.' },
  { id: 'CFG-PUBLIC-PRINCIPAL', cwe: 'CWE-732', severity: 'high', title: 'resource policy grants access to everyone',
    line: /"Principal"\s*:\s*(?:"\*"|\{\s*"AWS"\s*:\s*"\*"\s*\})|\bPrincipal["']?\s*[:=]?\s*["']?\*(?!\w)/,
    remediation: 'Name the specific accounts or roles that need access; a "*" principal makes the resource public.' },
  { id: 'CFG-WILDCARD-ACTION', cwe: 'CWE-269', severity: 'medium', title: 'policy allows every action',
    line: /"Action"\s*:\s*"(?:\*|[a-z0-9-]+:\*)"/, needs: /"Effect"\s*:\s*"Allow"/,
    remediation: 'Grant only the actions the role needs instead of a wildcard.' },
  { id: 'CFG-CORS-CREDENTIALS', cwe: 'CWE-942', severity: 'high', title: 'any origin allowed with credentials',
    line: /Access-Control-Allow-Origin["']?\s*[:,]\s*["']?\*|\borigin\s*:\s*["']\*["']|allow_origins\s*=\s*\[\s*["']\*["']\s*\]|CORS_ORIGIN_ALLOW_ALL\s*=\s*True/,
    needs: /Allow-Credentials["']?\s*[:,]\s*["']?true|credentials\s*:\s*true|allow_credentials\s*=\s*True|CORS_ALLOW_CREDENTIALS\s*=\s*True/i,
    remediation: 'Allow only named origins when credentials are sent; browsers must not share authenticated responses with any site.' },
  { id: 'CFG-OPEN-ADMIN-PORT', cwe: 'CWE-284', severity: 'high', title: 'administrative or database port open to the internet',
    line: /0\.0\.0\.0\/0|::\/0/, needs: /\b(?:22|3389|3306|5432|6379|27017|9200|11211|2375)\b/,
    remediation: 'Restrict the port to known addresses or a private network, and reach it through a bastion or VPN.' },
  { id: 'CFG-WORLD-WRITABLE', cwe: 'CWE-732', severity: 'medium', title: 'world-writable permissions',
    line: /\bchmod\s+(?:-R\s+)?0?777\b|\bchmod\([^)\n]*0o?777\b/,
    remediation: 'Grant write access only to the owner or group that needs it.' },
  { id: 'CFG-PRIVILEGED-CONTAINER', cwe: 'CWE-250', severity: 'high', title: 'container runs privileged',
    line: /\bprivileged\s*:\s*true\b|--privileged\b/,
    remediation: 'Drop privileged mode and grant only the specific capabilities the container needs.' },
];

// Weakness classes a model may use for the same setting a rule already reported.
const RELATED: Record<string, string[]> = {
  'CWE-489': ['CWE-215', 'CWE-94', 'CWE-11'], 'CWE-295': ['CWE-297', 'CWE-345'], 'CWE-732': ['CWE-200', 'CWE-284', 'CWE-276', 'CWE-668'],
  'CWE-942': ['CWE-346', 'CWE-284'], 'CWE-284': ['CWE-668', 'CWE-200'], 'CWE-347': ['CWE-345', 'CWE-287'], 'CWE-250': ['CWE-269'],
};
export const sameWeakness = (rule: string, other: string) => rule === other || (RELATED[rule]?.includes(other) ?? false);

const clip = (text: string, max: number) => (text.length > max ? `${text.slice(0, max - 1)}…` : text);

export function checkMisconfigurations(text: string): Finding[] {
  const findings: Finding[] = [];
  const lines = text.split('\n');
  const seen = new Set<string>();
  for (const rule of RULES) {
    if (rule.needs && !rule.needs.test(text)) continue;
    lines.forEach((source, index) => {
      const match = rule.line.exec(source) && !rule.skip?.test(source);
      // One finding per line and weakness: the high-severity variant of a rule wins over its general form.
      const key = `${rule.cwe}:${index + 1}`;
      if (!match || seen.has(key)) return;
      seen.add(key);
      findings.push({
        id: `${rule.id}:${index + 1}`, aliases: [rule.cwe], kind: 'static_rule', confidence: 'risk_indicator', severity: rule.severity,
        severity_basis: 'Severity of the insecure setting as written; whether this setting reaches production is not established.',
        evidence: [{ rule_id: rule.id, rule_version: '1', line: index + 1, quote: clip(source.trim(), 160), title: rule.title,
          reference: `https://cwe.mitre.org/data/definitions/${rule.cwe.slice(4)}.html` }],
        remediation: rule.remediation,
      });
    });
  }
  return findings.sort((a, b) => Number(a.evidence[0]!.line) - Number(b.evidence[0]!.line));
}

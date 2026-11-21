// Sanitized synthetic inputs with real package identities. Responses are always
// obtained from the actual review/source paths, never fixtures of success.
export const deeperCases = [
  { name: 'resolved-lockfile', expectedCount: 2, target: JSON.stringify({ kind: 'npm_lockfile', lockfile: { lockfileVersion: 3, packages: {
    '': { name: 'review-sample', version: '1.0.0' },
    'node_modules/json5': { version: '2.2.1', resolved: 'https://registry.npmjs.org/json5/-/json5-2.2.1.tgz' },
    'node_modules/json5/node_modules/minimist': { version: '1.2.5', resolved: 'https://registry.npmjs.org/minimist/-/minimist-1.2.5.tgz' },
  } } }) },
  { name: 'typescript-shell', expectedCount: 1, target: JSON.stringify({ kind: 'source_code', language: 'typescript', code: 'import { exec as run } from "node:child_process"; export function handler(req: any) { const command: string = req.query.command; run(command); }' }) },
  { name: 'typescript-benign', expectedCount: 0, target: JSON.stringify({ kind: 'source_code', language: 'typescript', code: 'import { execFile } from "node:child_process"; execFile("tool", [input]);' }) },
  { name: 'raw-workflow', expectedCount: 5, target: JSON.stringify({ kind: 'github_workflow_yaml', yaml: 'on: pull_request_target\npermissions: write-all\njobs:\n  test:\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n      - run: npm test -- ${{ github.event.pull_request.title }}\n        env:\n          TOKEN: ${{ secrets.TOKEN }}\n' }) },
  { name: 'raw-workflow-benign', expectedCount: 0, target: JSON.stringify({ kind: 'github_workflow_yaml', yaml: 'on: push\npermissions: read-all\njobs:\n  test:\n    steps:\n      - run: echo ready\n' }) },
];

# Product brief: Developer Security Intelligence Miner

## Current network check — November 21, 2026

The November 17 migration applies. The official Diamond is `0x72a70e949362670Bf8bceAd24eFC5b8f950aa08b`; the old `0x3624…eb99b` is retired. Registration **4938** was imported: the node reports it active and the new contract's raw registration contains the expected owner, YAML hash/URL and Intent; hosted bytes match. No re-registration, funding or transaction was needed. [Official addresses and migration notice](https://anjoman.ai/docs/protocol/addresses-and-params).

Local policy now pins the new Diamond and checks the live unsigned node payment destination against the contract token getter before signer use. Legacy MACHINA registration/swap/approval commands are blocked; current bonds use test USDC (live first-Intent amount: 1 USDC). The node currently offers Sepolia **escrow**, not Sepolia exact x402. The exact-only paid CLI therefore refuses before signing; escrow signing/deposit/accounting must be implemented and tested before further paid calls. Base/Solana offers are not silently selected. No automatic transaction was sent and no serving deployment/configuration changed.

The node catalogue shows post-migration scoring, but the latest observed result is **score 0, rank 13, epoch 27**. This proves scoring activity, not high quality or independent adoption; investigate it separately. The wallet-YAML endpoint returned zero entries despite the verified direct registration, so it is not a reliable sole absence check here. Ninety-two tests, typecheck and build pass. [Audit evidence and remaining gates](docs/evidence/migration-readiness-2026-11-21.json). Earlier milestones/archives below retain their November 3 scope; they do not establish current payment compatibility.


Supply evidence-backed developer-security reviews through Telegraph's SECURITY_REVIEW_GENERAL Intent. The user expanded the objective beyond advisory lookup to serve the developer exposure and AI-agent safety app. This is a bounded security service, not a promise to answer every security question.

## User journey

A caller gathers authorized project facts and sanitizes them → requests a security review through Telegraph → the Miner validates the input and performs the applicable checks → the caller sees findings, evidence origin/date, severity basis, confidence, remediation and missing coverage → the app decides whether to notify, require approval or start an authorized mitigation. The app binds and enforces permissions; the Miner does not execute actions or hold its wallet.

## Capability map

| Workflow | Input and analysis | Boundary |
| --- | --- | --- |
| Dependencies | Exact versions in eight normalized ecosystems; npm manifests and bounded npm v2/v3 snapshots including transitives; live OSV and alias grouping | Lockfiles: at most 20 unique versions/100 paths; unsupported entries fail the whole review. Supplied inventory is not filesystem/completeness/integrity attestation |
| Code change | Legacy script checks plus JS/TS parsing, lexical binding of ES-imported shell sinks and bounded tracing through unchanged local expressions | Narrow single-file indicators, no JSX, CommonJS sink matching, interprocedural flow, sanitizer proof or whole-repo audit |
| Deployment | Normalized TLS/debug/environment facts | Two configuration checks, not raw infrastructure parsing |
| Agent action | Typed operation/origin/approval/impact/scope/execution/data classifications | Seven policy indicators; no raw command execution, prompt-injection detection or enforcement |
| Credential exposure | Provider/environment/privilege/exposure/revoked/agent-use metadata | Two policy indicators; no raw secret value, live validity test or provider account access |
| CI/CD | Normalized facts or raw GitHub Actions YAML: declared job permissions, PR-head checkout/run paths, secret expressions, shell interpolation and action pins | Five bounded risk families; no condition evaluation, actual permission/approval inspection, matrices or reusable jobs |
| Project triage | Exact-version advisory groups, matched CVE KEV/EPSS, dated exposure assertions and separate incident classifications | 1–10 assets, at most five selected matched CVEs; caller facts are unverified, no compromise/account/enforcement claim |
| Local source preparation | Pattern detection/redaction before creating a private request file; no networking | Possible secrets, not verified active credentials; finite patterns cannot guarantee complete removal |
| Exploitation context | 1–5 exact CVEs against CISA KEV official mirror and FIRST EPSS | Catalog evidence and dated prediction; not package applicability or proof this project was compromised |

## Evidence and authenticity

OSV is an aggregator with multiple original sources, including GitHub and ecosystem maintainers. Mirrored advisories are not independent corroboration. CISA KEV supplies a different observation (catalog listing), and FIRST supplies a different output (exploitation prediction). Their roles must remain visible. Deterministic policy findings cite versioned rules and normalized evidence paths; they are risk indicators over caller assertions, not confirmed exploits. Unknown severity and missing predictions remain unknown.

Any required source failure, stale context, malformed identity or exceeded budget returns an incomplete error without a success verdict. Zero findings means null/unknown, never Secure. Counts may include multiple policy indicators for one underlying action and must not be advertised as confirmed vulnerability counts.

## Current implementation status

Project triage is implemented, deployed and active under registration 4938. Ninety engineering tests, seventeen live source controls, prior 24-case source/workflow regression, compiled reviewer journey and all 49 normal load expectations pass. Eight dependency ecosystems are supported, including PHP/Composer; source analysis stays JS/TS and does not assess the PHP engine. Three genuine paid project requests have verified receipt, transfer and original signal commitments, with 21, eight and eight native advisory groups. **Post-fix eight-ID canonical conversion passes:** a fourth paid project request returns all fields ok, exactly matching the verified original report. Three earlier failures remain preserved; larger/empty post-fix cases are not reverified. The CLI now fails canonical acceptance checks without reopening settled journals. Evidence: docs/evidence/project-triage-readiness-2026-11-03.json.

## Remaining acceptance work

The reported fix now passes the previously failing eight-ID project scenario without local code/configuration changes. Larger/empty post-fix cases remain unverified; do not truncate findings or replay settled requests. The existing README contains the reviewer walkthrough, source/evidence packaging command and factual submission handoff draft. Independent external quality assessment, recorded/public demo or reviewer handoff, contact/showcase choices and official submission remain. No arbitrary infrastructure/account scanner, universal language analyzer, automatic mitigation or independently verified adoption is claimed.

See IMPLEMENTATION_PLAN.md for sequence, INTENT_READINESS.md for sources and diagnostics, and README.md for the public contract. Only the existing Markdown files are used.

Quality and demand: engineering/conformance/source/load results support this bounded implementation, not universal security accuracy or a high-demand claim. Independent security review, third-party use and willingness to pay remain unproven. Further features require justified app needs rather than adding unsupported breadth.

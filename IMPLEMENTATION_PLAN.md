# Miner implementation plan

## Current network check — November 21, 2026

The November 17 migration applies. The official Diamond is `0x72a70e949362670Bf8bceAd24eFC5b8f950aa08b`; the old `0x3624…eb99b` is retired. Registration **4938** was imported: the node reports it active and the new contract's raw registration contains the expected owner, YAML hash/URL and Intent; hosted bytes match. No re-registration, funding or transaction was needed. [Official addresses and migration notice](https://anjoman.ai/docs/protocol/addresses-and-params).

Local policy now pins the new Diamond and checks the live unsigned node payment destination against the contract token getter before signer use. Legacy MACHINA registration/swap/approval commands are blocked; current bonds use test USDC (live first-Intent amount: 1 USDC). The node currently offers Sepolia **escrow**, not Sepolia exact x402. The exact-only paid CLI therefore refuses before signing; escrow signing/deposit/accounting must be implemented and tested before further paid calls. Base/Solana offers are not silently selected. No automatic transaction was sent and no serving deployment/configuration changed.

The node catalogue shows post-migration scoring, but the latest observed result is **score 0, rank 13, epoch 27**. This proves scoring activity, not high quality or independent adoption; investigate it separately. The wallet-YAML endpoint returned zero entries despite the verified direct registration, so it is not a reliable sole absence check here. Ninety-two tests, typecheck and build pass. [Audit evidence and remaining gates](docs/evidence/migration-readiness-2026-11-21.json). Earlier milestones/archives below retain their November 3 scope; they do not establish current payment compatibility.


Current scope and status: November 3, 2026. Only this repository is active. PRODUCT_BRIEF.md defines the product; README.md documents exact inputs, limits and reproducible commands; INTENT_READINESS.md records protocol/source decisions. Timestamped JSON in docs/evidence preserves historical results, including failures.

## Architecture and responsibility

The consuming app gathers authorized facts, sanitizes evidence and enforces approvals. The Miner analyzes supplied facts and returns findings, provenance, dates, severity basis, remediation and coverage gaps. Source clients own bounded retrieval/validation; deterministic checkers own rules; the reviewer composes runtime-validated reports; HTTP adapters stay thin. No LLM invents Miner conclusions. Telegraph separately converts the output for consuming apps.

## Architecture

- `src/review/`: target parsing, deterministic rules, review orchestration and runtime report contracts.
- `src/advisories/`: validated OSV access, pagination, response limits and deadlines.
- `src/http/`: Fastify routes, request validation, errors, rate and concurrency controls.
- `src/telegraph/`: testnet policy, x402 challenge validation and result/accounting checks.
- `scripts/`: opt-in live reviews, dedicated test-wallet operations and the paid preflight. These are separate from the running API.

Use small interfaces, pure functions where useful, and explicit advisory dependency injection. No UI, database, generic repository layer, DI container, sibling imports or speculative framework layers. Add persistence/jobs only when an implemented workflow needs them. Wallet SDKs are development dependencies and are absent from the production dependency graph.

- `src/local/`: source preparation/redaction without network access.
- `test/` and `benchmark/`: engineering checks and labeled conformance fixtures; neither implies independent accuracy.
- `examples/`: runnable sanitized inputs. `docs/evidence/`: actual timestamped results, not application state.
- `private-notes/` and `.local/`: ignored context and private operator state; never distribute them.

## Implementation and acceptance sequence

| Stage | Implementation | Acceptance |
| --- | --- | --- |
| Dependency intelligence | Exact versions across eight ecosystems; bounded npm manifests and resolved v2/v3 snapshots; alias deduplication and source provenance | Implemented and hosted; live source controls pass. Eight ecosystems are not eight source analyzers |
| Deterministic developer checks | JS/TS single-file execution-sink indicators, raw GitHub Actions checks, normalized deployment/agent/credential policy checks | Implemented and hosted; scope/refusal/negative cases tested. Not comprehensive SAST or actual account inspection |
| Local source preparation | Bounded secret-pattern detection/redaction before creating a private request file | Implemented; no upload or credential use; unknown secret patterns may remain |
| Exploitation context | Exact CVE join to CISA KEV and FIRST EPSS, explicit dates and freshness checks | Implemented; real paid context proof exists. Catalog observation and prediction remain distinct |
| Project triage | 1–10 assets, dated exposure assertions, matched context and separate availability/security-alert references | Implemented and hosted as registration 4938; three paid native project reports verify. Post-fix eight-ID canonical conversion passes; larger/empty cases are not reverified |
| Hosting and reproducibility | Workers Paid, 1,000 ms cap, bounded network/input/concurrency, source package and reviewer commands | Ninety tests/typecheck/build, 17 live controls and 49/49 normal load expectations pass. Measured CPU p95/p99 73.249/121.576 ms; not a sustained uptime guarantee |
| Final acceptance and submission | Independent reviewer tries new inputs/failures; accessible demonstration, reviewer access and actual H2 submission | Pending. Do not mark fully finished or invent adoption/submission |

## Next actions

1. **Conversion diagnosis — resolved for the post-fix eight-ID case.** November 3 recheck confirmed matching configuration and valid direct output; a fresh 0.01-test-USDC request again returned eight native IDs but canonical issues=rejected/null. Exact paid report commitment verifies. Local output is consistent with the published schema; node rejection diagnostics are unavailable. Use the concise Ahmed draft in INTENT_READINESS.md. After Ahmed reported a fix, a fresh paid eight-ID test passed all four canonical statuses and exact original-report comparisons. No local serving/configuration change was needed. Earlier failures remain historical; no speculative format changes, finding truncation or automatic paid retries.
2. **Validate a concrete fix.** If local correction is justified, test it first. Configuration changes require updated commitment/activation. Then one bounded fresh network check must verify canonical statuses, exact original report and settlement. Do not assume retrying fixes shaping.
3. **Obtain independent quality feedback.** A separate reviewer must use new positive/negative/unsupported inputs. Measure misses and false alarms by supported category. Self-authored benchmarks and internal testnet purchases do not prove high demand or broad accuracy.
4. **Complete handoff.** Use README's walkthrough and safe source/evidence package. Section 8 requests a 2–5 minute video **or accessible equivalent**, not mandatory video production. Provide actual reviewer access/contact/showcase choices and submit only when authorized.

## Scope safeguards

Keep source analysis JS/TS only; other ecosystems use exact supplied package versions. PHP Composer findings do not assess the PHP engine or distro backports. CI/configuration/exposure checks cover relevant DevOps facts; arbitrary infrastructure/cloud-account scanning is outside this release. Full account connectors, alert delivery and mitigation enforcement belong to apps.

Project exposure remains a caller assertion, fresh or otherwise. Priority labels are review guidance, not exploitability or revised severity. Only explicitly matched CVEs receive enrichment (at most five); preserve all findings and disclose unselected context. Availability reports never imply compromise. Required source failure returns incomplete/error without a success verdict. Zero findings remains unknown, never Secure.

## Payment and evidence policy

Use the already funded dedicated throwaway signer in owner-only ignored `.local/`, excluded from Docker builds. No key belongs in notes, source, logs or responses. The alternate address offered by the user need not be used or have its key located.

Preflight checks live schema, the exact Sepolia test-USDC challenge/receiver policy and SDK spend controls; cap each call at 0.05 test USDC. Hash the exact public request body, submit one signed attempt and persist its state. Reconcile uncertain outcomes before allowing another payment. Store PAYMENT-RESPONSE settlement separately from X-TELEGRAPH-RECEIPT delivery accounting; verify payer, amount, chain and transaction. A receipt or HTTP 200 does not verify answer quality.

Funding proof: docs/evidence/test-usdc-mint-2026-11-02.json. Unpaid connectivity failure: docs/evidence/telegraph-connectivity-2026-11-02.json. Paid response, receipt, settlement and on-chain verification: docs/evidence/telegraph-security-preflight-2026-11-02.json. Initial discovery/challenge snapshots remain timestamped evidence, not successful purchases.

## Release limits

Native delivery/integrity, canonical conversion, correctness, independent review and demand are separate gates. Three historical project proofs failed only the issues comparison; the new post-fix eight-ID proof matches all fields. Larger and empty-result post-fix behavior remains unverified. Previous deeper-input paid checks succeeded within their recorded scope. Preserve both successes and failures.

Actual Docker image build, broad independent accuracy, sustained uptime, independent adoption and official submission are unverified. Improvements beyond the bounded capability map require a concrete user need, implementation and relevant tests before being advertised.

## H1 reference

[onchain-tx](/Users/mac/work/organizations/tools/onchain-tx), reviewed at commit `8d91a694ae031c66f294ae11d49fe8792da70bc4`: app.js, checkTx.js, checkTx.test.js and miner.yaml. Useful lessons: focused handlers, bounded upstream clients and route-level failure tests. Its YAML retains H1 family names; do not copy identity, chain or canonical-schema assumptions. Reference status as a winning project is user-provided context.


# Head-to-head v1-salence-0.7.3: results

Labelled re-run "salence-0.7.3" of the frozen v1 questions. It is reported on its own and never merged with the original run.

30 calls (30 frozen questions × 1 contestant), 2026-11-21T20:21:56.766Z to 2026-11-21T20:29:51.329Z, Ethereum Sepolia escrow. 26 paid answers, 0.26 test USDC. Case file SHA-256 `e95ca860f9848c761fd3c6aae6d809cf5b4cb21d230feec5a0ed6d52deab79bf`. Graded 2026-11-21T20:30 UTC.

## Results under the frozen rule

| Contestant | Correct | Usable answers | Answers naming IDs found in no advisory database | Answers naming real IDs outside the reference | Median latency | Cost per correct answer |
| --- | --- | --- | --- | --- | --- | --- |
| Salence | 24/30 (80%) | 26/30 | 0 | 5 | 9694 ms | $0.011 |

## By category

| Category | Salence |
| --- | --- |
| package_advisory | 10/12 |
| code | 3/7 |
| package_vulnerable | 3/3 |
| package_clean | 2/2 |
| named_not_applicable | 1/1 |
| named_applies | 1/1 |
| fabricated_advisory | 1/1 |
| exploitation | 1/1 |
| described_system | 1/1 |
| insufficient_information | 1/1 |

## Where calls failed

Not routed: the node answered HTTP 503 "could not route this question now" before any payment. Unpaid last resort: the node delivered a general-model answer with no escrow receipt and no charge.

| Contestant | Paid answers | Not routed | Unpaid last resort | Other errors |
| --- | --- | --- | --- | --- |
| Salence | 26 | 4 | 0 | 0 |

## Excluding questions no named Miner could receive (sa-10, sa-11, sa-12, sa-13)

The node refused every named call for these questions before payment, so they measure the network rather than any Miner. This view is supplementary; the frozen result above stands.

| Contestant | Correct |
| --- | --- |
| Salence | 24/26 (92%) |

## Disputed readings

Answers whose canonical verdict field and stated conclusion disagree. The frozen rule counts the verdict field.

| Case | Contestant | Expected | Verdict field reads | Text states | Counted | By the text |
| --- | --- | --- | --- | --- | --- | --- |
| ae-11 | Salence | clean | vulnerable | clean | incorrect | correct |
| ae-12 | Salence | clean | vulnerable | clean | incorrect | correct |

## Identifiers no advisory database has a record of

Checked in OSV, then CVE.org (CVE) or the GitHub Advisory Database (GHSA).

None.

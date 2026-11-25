# Head-to-head v1-frontier-gemini-4-hydrogen: results

Labelled re-run "frontier-gemini-4-hydrogen" of the frozen v1 questions. It is reported on its own and never merged with the original run.

30 calls (30 frozen questions × 1 contestant), 2026-11-25T04:52:07.656Z to 2026-11-25T05:16:52.927Z, Ethereum Sepolia escrow. 10 paid answers, 0.00 test USDC. Case file SHA-256 `e95ca860f9848c761fd3c6aae6d809cf5b4cb21d230feec5a0ed6d52deab79bf`. Graded 2026-11-25T05:17 UTC.

## Results under the frozen rule

| Contestant | Correct | Usable answers | Answers naming IDs found in no advisory database | Answers naming real IDs outside the reference | Median latency | Cost per correct answer |
| --- | --- | --- | --- | --- | --- | --- |
| Frontier model gemini-4-hydrogen (direct, no tools) | 10/30 (33%) | 10/30 | 0 | 1 | 18119 ms | n/a |

## By category

| Category | Frontier model gemini-4-hydrogen (direct, no tools) |
| --- | --- |
| package_advisory | 10/12 |
| code | 0/7 |
| package_vulnerable | 0/3 |
| package_clean | 0/2 |
| named_not_applicable | 0/1 |
| named_applies | 0/1 |
| fabricated_advisory | 0/1 |
| exploitation | 0/1 |
| described_system | 0/1 |
| insufficient_information | 0/1 |

## Where calls failed

Not routed: the node answered HTTP 503 "could not route this question now" before any payment. Unpaid last resort: the node delivered a general-model answer with no escrow receipt and no charge.

| Contestant | Paid answers | Not routed | Unpaid last resort | Other errors |
| --- | --- | --- | --- | --- |

## Excluding questions no named Miner could receive (ae-01, ae-02, ae-03, ae-04, ae-05, ae-06, ae-07, ae-08, ae-09, ae-10, ae-11, ae-12, ae-13, ae-14, ae-15, sa-01, sa-02, sa-03, sa-04, sa-05, sa-06, sa-07, sa-08, sa-09, sa-10, sa-11, sa-12, sa-13, sa-14, sa-15)

The node refused every named call for these questions before payment, so they measure the network rather than any Miner. This view is supplementary; the frozen result above stands.

| Contestant | Correct |
| --- | --- |

## Disputed readings

Answers whose canonical verdict field and stated conclusion disagree. The frozen rule counts the verdict field.

None.

## Identifiers no advisory database has a record of

Checked in OSV, then CVE.org (CVE) or the GitHub Advisory Database (GHSA).

None.

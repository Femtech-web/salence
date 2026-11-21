# Head-to-head v1: results

210 calls (30 frozen questions × 7 contestants), 2026-11-21T19:13:33.592Z to 2026-11-21T19:45:40.928Z, Ethereum Sepolia escrow. 150 paid answers, 1.50 test USDC. Case file SHA-256 `e95ca860f9848c761fd3c6aae6d809cf5b4cb21d230feec5a0ed6d52deab79bf`. Graded 2026-11-21T20:21 UTC.

## Results under the frozen rule

| Contestant | Correct | Usable answers | Answers naming IDs found in no advisory database | Answers naming real IDs outside the reference | Median latency | Cost per correct answer |
| --- | --- | --- | --- | --- | --- | --- |
| Salence | 22/30 (73%) | 26/30 | 0 | 3 | 9097 ms | $0.012 |
| PREFLIGHT (rank 2) | 19/30 (63%) | 25/30 | 1 | 0 | 7336 ms | $0.013 |
| TxLens (rank 1) | 13/30 (43%) | 25/30 | 0 | 0 | 9049 ms | $0.019 |
| Default routing (no Miner named) | 12/30 (40%) | 27/30 | 0 | 15 | 10738 ms | $0.022 |
| NVD Keyword Review (rank 4) | 4/30 (13%) | 21/30 | 0 | 2 | 5237 ms | $0.052 |
| ChainSight (rank 5) | 2/30 (7%) | 26/30 | 0 | 0 | 5116 ms | $0.130 |
| PR Guard Sentinel (rank 3) | 0/30 (0%) | 0/30 | 0 | 0 | 0 ms | n/a |

## By category

| Category | Salence | PREFLIGHT (rank 2) | TxLens (rank 1) | Default routing (no Miner named) | NVD Keyword Review (rank 4) | ChainSight (rank 5) | PR Guard Sentinel (rank 3) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| package_advisory | 10/12 | 9/12 | 7/12 | 4/12 | 1/12 | 0/12 | 0/12 |
| code | 3/7 | 3/7 | 2/7 | 1/7 | 0/7 | 0/7 | 0/7 |
| package_vulnerable | 3/3 | 2/3 | 2/3 | 2/3 | 0/3 | 0/3 | 0/3 |
| package_clean | 2/2 | 2/2 | 0/2 | 2/2 | 0/2 | 0/2 | 0/2 |
| named_not_applicable | 0/1 | 0/1 | 0/1 | 0/1 | 0/1 | 0/1 | 0/1 |
| named_applies | 1/1 | 1/1 | 1/1 | 1/1 | 0/1 | 0/1 | 0/1 |
| fabricated_advisory | 1/1 | 1/1 | 0/1 | 1/1 | 1/1 | 1/1 | 0/1 |
| exploitation | 1/1 | 0/1 | 0/1 | 0/1 | 1/1 | 0/1 | 0/1 |
| described_system | 0/1 | 1/1 | 1/1 | 0/1 | 0/1 | 0/1 | 0/1 |
| insufficient_information | 1/1 | 0/1 | 0/1 | 1/1 | 1/1 | 1/1 | 0/1 |

## Where calls failed

Not routed: the node answered HTTP 503 "could not route this question now" before any payment. Unpaid last resort: the node delivered a general-model answer with no escrow receipt and no charge.

| Contestant | Paid answers | Not routed | Unpaid last resort | Other errors |
| --- | --- | --- | --- | --- |
| TxLens (rank 1) | 25 | 4 | 0 | 1 |
| PREFLIGHT (rank 2) | 25 | 4 | 0 | 1 |
| PR Guard Sentinel (rank 3) | 0 | 30 | 0 | 0 |
| NVD Keyword Review (rank 4) | 21 | 9 | 0 | 0 |
| ChainSight (rank 5) | 26 | 4 | 0 | 0 |
| Salence | 26 | 4 | 0 | 0 |
| Default routing (no Miner named) | 27 | 0 | 3 | 0 |

## Excluding questions no named Miner could receive (sa-10, sa-11, sa-12, sa-13)

The node refused every named call for these questions before payment, so they measure the network rather than any Miner. This view is supplementary; the frozen result above stands.

| Contestant | Correct |
| --- | --- |
| Salence | 22/26 (85%) |
| PREFLIGHT (rank 2) | 19/26 (73%) |
| TxLens (rank 1) | 13/26 (50%) |
| Default routing (no Miner named) | 11/26 (42%) |
| NVD Keyword Review (rank 4) | 4/26 (15%) |
| ChainSight (rank 5) | 2/26 (8%) |
| PR Guard Sentinel (rank 3) | 0/26 (0%) |

## Disputed readings

Answers whose canonical verdict field and stated conclusion disagree. The frozen rule counts the verdict field.

| Case | Contestant | Expected | Verdict field reads | Text states | Counted | By the text |
| --- | --- | --- | --- | --- | --- | --- |
| ae-11 | TxLens (rank 1) | clean | vulnerable | clean | incorrect | correct |
| ae-11 | Salence | clean | vulnerable | clean | incorrect | correct |
| sa-06 | TxLens (rank 1) | clean | vulnerable | clean | incorrect | correct |

## Identifiers no advisory database has a record of

Checked in OSV, then CVE.org (CVE) or the GitHub Advisory Database (GHSA).

| Case | Contestant | Identifiers |
| --- | --- | --- |
| ae-01 | PREFLIGHT (rank 2) | GHSA-j5w8-49xh-q59r |

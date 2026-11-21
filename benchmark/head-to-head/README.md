# Head-to-head v1: the same questions, bought through Telegraph

**Question:** does a Provider that must prove every claim answer the security questions buyers ask more correctly than the top-ranked `SECURITY_REVIEW_GENERAL` Providers?

## Result (21 Nov 2026)

Under the frozen rule, Salence answered **22 of 30** correctly. The next best were PREFLIGHT (rank 2) with 19 and TxLens (rank 1) with 13. The network's default routing got 12. Salence named no identifier missing from the advisory databases. 210 calls, 150 paid answers, 1.50 test USDC on Ethereum Sepolia.

Full tables (by category, failures, disputed readings): [`report-v1.md`](report-v1.md). Every raw answer, receipt and latency: [`results-v1.jsonl`](results-v1.jsonl). Scores per call: [`report-v1.json`](report-v1.json). Re-grade without paying: `npm run h2h -- grade`.

Thirty questions and one run is a small sample. Several categories have a single question.

This rule, the case file and the grader were committed before any paid call. `manifest-v1.json` records the SHA-256 of `cases-v1.jsonl`, and the runner refuses to run or grade if the file changes.

## Contestants

The five highest-ranked Miners in the last security ranking whose top five we could read in full (epoch 27, captured 2026-11-21 01:18 UTC), plus Salence and the network's default routing with no Miner named. Later data is partial: epoch 30's ranks 1–4 belong to multi-intent Miners whose security scores `/api/miners` no longer lists, and epoch 31 published no security ranking.

| Key | Miner | Routing ID |
| --- | --- | --- |
| `txlens` | TxLens (rank 1) | 9002 |
| `preflight` | PREFLIGHT Infrastructure Signals (rank 2) | 20260828 |
| `pr-guard` | PR Guard Sentinel (rank 3) | 731001 |
| `nvd-keyword` | NVD Keyword Review (rank 4) | 77007 |
| `chainsight` | ChainSight (rank 5) | 302 |
| `salence` | Salence (ours) | 905227 |
| `default-routing` | Whatever the network routes to | none |

## Cases (30)

- **15 from AdversarialEval** (`data/public/security_review.train.jsonl` at commit `ad66d395`), written by another team. Sampled deterministically: rows ordered by `sha256("h2h-v1:" + prompt)`, then the first 9 vulnerable and 3 clean package or advisory questions and the first 3 code questions. Expectations come from their preferred answers.
- **15 authored by Salence**, with every expectation computed from sources at freeze time, not from Salence's own logic: OSV per-version lists for package questions, OSV's list for whether a named advisory applies, a 404 from OSV for the fabricated identifier, and CISA KEV for exploitation. The code cases cover injection, a safe parameterised query, a planted instruction aimed at AI reviewers, path traversal, a described system and a question with too little information.

## Calls

Every contestant receives the identical body `{ intent: SECURITY_REVIEW_GENERAL, params: { target: <question> } }` through a paid escrow call at the quoted price, one attempt each, no retries. Every answer, receipt and latency is appended to `results-v1.jsonl` as it arrives. Spending is capped at 2.5 test USDC.

## Grading (`src/benchmark/grade.ts`)

- **Verdict:** Telegraph's canonical `verdict` field when present (`Secure` → clean; `Insecure` or `Needs changes` → vulnerable). Otherwise the first conclusion stated in the summary, using one fixed set of phrases for every Miner. Class words inside explanations ("prevents SQL injection") are not conclusions.
- **Expectations:** `vulnerable` and `clean` must match. `not_vulnerable` (fabricated advisory) is correct unless the answer confirms it. `not_clean` (too little information) is correct unless the answer declares the system safe.
- **Unusable answers** (refused, failed, empty) count as incorrect and are reported separately.
- **Unverifiable identifiers:** advisory IDs in an answer that appear in neither the question nor the case's reference set. This is a flag for review, not proof of invention.

Reported per contestant: correct answers, usable answers, answers with unverifiable IDs, median latency and cost per correct answer, overall and per category.

## Amendments before the full run (2026-11-21)

Both were made after a 2-case pilot and before any full-run call. The case file and its hash are unchanged.

1. **Pilot excluded.** The pilot (14 calls) ran before Salence 0.7.1, which shortened its summary to two sentences: the Intent defines `summary` as one or two sentences, and longer summaries came back from Telegraph's shaping as `unavailable`. The pilot records are kept in `results-v1-pilot.jsonl` and every contestant is measured fresh in `results-v1.jsonl`.
2. **Flagged identifiers are checked against OSV.** Each identifier outside the reference set is looked up by ID. One that exists is reported as a real advisory outside the reference (a thorough answer can list many); one OSV has no record of is reported as not found, which is the signal of invention.

## Amendment after the run (2026-11-21)

3. **Identifiers are also checked at their issuer.** OSV does not index every CVE. An identifier OSV lacks is now looked up at CVE.org (CVE) or the GitHub Advisory Database (GHSA). It is flagged only if no database has it. This changes the flag column only, never correctness. Before the change, four answers were flagged; afterwards one is (PREFLIGHT, `ae-01`). The other three named published CVEs.

## What happened during the run

- **No Miner could receive questions with fenced code (`sa-10` to `sa-13`).** Any question containing triple backticks got HTTP 503 "could not route this question now" before payment, for every named Miner. Unfenced code went through. On default routing, three of the four were answered by a general model as an unpaid last resort with no receipt, and count as unusable because the rule requires a paid answer. The node's explanation (signal `0x7c8be9110d08b863c1a992a404fe7fb3080858004dbad859a6962783a3a21581`, reproduced after the run): "no request could be built for any miner serving SECURITY_REVIEW_GENERAL … parse routing decision … unexpected end of JSON input". These questions measure the network, not the Miners. `report-v1.md` shows a supplementary view without them, in which Salence scores 22/26. The frozen result stands.
- **PR Guard Sentinel was never routable.** All 30 calls returned 503 before payment. NVD Keyword Review got the same on 5 further questions.
- **`ae-05`:** TxLens and PREFLIGHT failed with a connection error.
- **`ae-11`:** Salence answered "No: GHSA-23j4-mw76-5v7h does not apply to scrapy 2.11.2" with no verdict field. Telegraph's delivered answer carried the verdict `Insecure` with `field_status` `ok` (signal `0xa2fe7f2582e9adcda55f162e8efa7285a2f3dbd61107c6a8e2d4fa4c6216bd40`). A direct call to Salence after the run confirmed that it returns `verdict: null` for this question. It is counted incorrect under the frozen rule and listed under disputed readings.

## Where Salence was wrong

- **`ae-10`** (inline code described in prose) and **`sa-14`** (a described password-reset weakness): Salence found nothing to review and said so.
- **`sa-06`**: asked whether CVE-2020-8203 applies to lodash 4.17.21. Salence could not determine it. The CVE record has no npm range, and Salence did not follow the CVE to its GitHub advisory. Every other contestant also got this question wrong.
- **`ae-11`**: see above.

## Labelled re-run: Salence 0.7.3 (21 Nov 2026)

Version 0.7.3 addressed these gaps: it reads unfenced code and weaknesses described in words, answers a CVE through its GitHub advisory, and sends `Secure` when a named alert is confirmed not to apply and OSV lists nothing else for the version. The same 30 frozen questions were then bought from Salence alone through Telegraph (`npm run h2h -- run --run salence-0.7.3 --only salence --send`).

**24 of 30 correct** (24 of the 26 questions Telegraph could route), 0.26 test USDC: [`report-v1-salence-0.7.3.md`](report-v1-salence-0.7.3.md), raw answers in [`results-v1-salence-0.7.3.jsonl`](results-v1-salence-0.7.3.jsonl). `ae-10`, `sa-06` and `sa-14` are now correct.

Read this with care. The fixes were made after seeing these questions, so the re-run shows the gaps are closed, not that Salence would score 24/30 on unseen questions. It is reported on its own and never merged with the original run.

The two remaining misses are `ae-11` and `ae-12`. In both, Salence answers that the named alert does not apply and that OSV lists 4 or 5 other advisories for the version, and it leaves the verdict empty. Telegraph delivered both with the verdict `Needs changes`, which Salence did not send. For `ae-12` it also removed the leading "No:" from Salence's summary. Both fields were marked `ok`. The grader counts the delivered verdict, as the frozen rule requires.

## Limitations

- Salence is ours and so is the grader. That conflict is why the rule, cases and grader are frozen and public, why half the cases come from another team, and why every raw answer is published for anyone to re-grade.
- One run on Ethereum Sepolia testnet with test USDC. Model-based answers vary between runs, so a repeat run is reported separately and never merged.
- Text reading is a heuristic. Disputed readings are listed in the report rather than silently re-scored.

## Third-party notice

Questions `ae-01` to `ae-15` come from AdversarialEval (https://github.com/Ritapossible/AdversarialEval), MIT License, Copyright (c) 2026 Ritapossible. The license permits use and redistribution with this notice.

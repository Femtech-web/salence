# Evidence archive: earlier versions (2 to 21 November 2026)

These files record the version of this Miner that came before Salence. It answered structured targets only (an exact `npm:` package, or a JSON envelope for manifests, lockfiles, source files, workflows and CVE lists) and was registered on Telegraph under the slug `evidence-security-review`, updated from registration 4890 through 4938. On 21 November 2026, `updateMiner` replaced registration 4938 with Salence (registration 6157); see [`../salence-update-2026-11-21.json`](../salence-update-2026-11-21.json).

They are kept so earlier claims remain checkable. None of them describes Salence's current behaviour.

| Files | What they record |
| --- | --- |
| `telegraph-security-preflight-*`, `telegraph-activation-paid-*`, `release-readiness-paid-*` | Paid test calls through Telegraph on Ethereum Sepolia, with receipts and transfers |
| `signal-*.json` | The original paid reports, recomputed against their on-chain signal commitments (`npm run evidence:signal`) |
| `miner-registration-*`, `migration-*-2026-11-21.json` | Registration, and the audit of registration 4938 after Telegraph's 17 November contract migration |
| `benchmark-*`, `reviewer-*`, `triage-*`, `expansion-*`, `deeper-*`, `osv-*` | Self-authored conformance suites and live-source checks for the structured targets |
| `cloudflare-*`, `availability-*`, `clean-install-*` | Worker load, CPU, availability and clean-install checks |
| `readiness-2026-11-02/` | Snapshots of Telegraph's public Intent, Miner and scoring endpoints on 2 November |

Some of these runs failed or were partial, and the files say so. They were recorded as they happened and have not been edited since.

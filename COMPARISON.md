# saferico-cli next to the other Solidity scanners

Facts about other tools come from their own public pages, read on 2026-12-22
(links below). Accuracy numbers for SaferICO are in
[bench/RESULTS.md](bench/RESULTS.md); Slither's on the same labelled files come
from the CI job `SaferICO vs Slither` ([bench/compare.mjs](bench/compare.mjs)),
which installs Slither and solc and prints both every run.

## Features

| | saferico-cli 1.3 | Slither | Aderyn | SolidityScan | Nethermind AuditAgent |
| --- | --- | --- | --- | --- | --- |
| Price | free, MIT CLI | free, AGPLv3 | free, GPL-3.0 | sales-led, "starts at $29.99" | $0.05 per billable line; $50 free credit |
| Where your code goes | stays on your machine | stays on your machine | stays on your machine | their service | their service |
| Needs a compile | no | yes (solc AST; Foundry/Hardhat for imports) | uses its own AST backend | no | no |
| Detectors | 201 engine + 3 local | about 100 | listed on its site | not stated here | AI review |
| Inline suppression | `saferico-disable-next-line`, `-line`, `-file`, `-start/-end`, with a reason | `slither-disable-next-line`, `-start/-end` | not documented in its README | — | — |
| Triage / baseline | `.saferico-ignore.json` with required reasons, `--write-baseline` | `--triage-mode`, `slither.db.json` | — | — | baseline scans free in CI |
| Only changed files | `--diff <ref>` | — | — | — | CI pull-request scans ($2 minimum) |
| Detector selection | `--only-detectors`, `--exclude-detectors` | `--detect`, `--exclude` | — | — | — |
| Reports | table, JSON, SARIF, Markdown, GitHub annotations | text, JSON, SARIF, Markdown checklist | Markdown, JSON, SARIF | PDF / web | web |
| Says what it removed and why | yes, every precision-pass drop with its rule | no | no | no | no |
| Second engine in the same run | Slither, with agreement marked | — | — | — | — |
| MCP server for agents | local, included | separate project | — | — | yes |

## Accuracy, said plainly

Measured on GitHub CI on 2026-12-22, same 21 labelled files and 9 clean files,
same scoring (bench/compare.mjs):

| Tool | Known bugs caught (medium+) | High/critical alarms on clean files |
| --- | --- | --- |
| saferico-cli 1.3 | **21 of 21** | 4 |
| SaferICO engine alone (`--raw`) | 19 of 21 | 14 |
| Slither 0.11.6 | 10 of 21 | **0** |

- SaferICO finds more of the labelled bugs; Slither is quieter on correct
  code. Slither has no detector for a mint with no access control, signature
  replay or spot-price oracles, which is most of its misses; its checks are
  matched to bug classes through the table in lib/slither.mjs, so a Slither
  check that describes the bug under another name could be undercounted.
- The 4 SaferICO alarms on clean code are a vault's rounding and fee-on-transfer
  accounting (caveats, but too loud at high) and one signature check on a
  contract that does everything right. This is where accuracy still lags
  Slither.
- SaferICO is pattern-based. On SmartBugs curated it catches 121 of 140,
  weakest on denial of service (2 of 6), front-running (1 of 4) and access
  control (10 of 18). Aderyn was not measured.
- On audited code, 6% of files still carry a critical after the precision
  pass (12 criticals across 184 files), down from 37%. Not zero.

## Sources

- Slither: <https://raw.githubusercontent.com/crytic/slither/0.11.6/README.md>,
  usage and triage: <https://secure-contracts.com/program-analysis/slither/docs/src/Usage.html>
- Aderyn: <https://raw.githubusercontent.com/Cyfrin/aderyn/dev/README.md>
- SolidityScan: <https://www.xpay.sh/saas-pricing/solidityscan/>
- AuditAgent: <https://docs.auditagent.nethermind.io/pricing/scan-pricing>

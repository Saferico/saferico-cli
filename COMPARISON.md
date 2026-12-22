# saferico-cli next to the other Solidity scanners

Facts about other tools come from their own public pages, read on 2026-12-22
(links below). Accuracy numbers for SaferICO are in
[bench/RESULTS.md](bench/RESULTS.md); Slither's on the same labelled files come
from the CI job `SaferICO vs Slither` ([bench/compare.mjs](bench/compare.mjs)),
because Slither needs solc, which that job installs.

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

- On the labelled fixtures SaferICO catches 21 of 21 known bugs, with 4 high
  alarms on 9 clean files. Slither's numbers on the same files are printed by
  CI; Slither has no detector for missing access control on a mint, signature
  replay or spot-price oracles, so expect it lower on recall there and strong
  on the data-flow bugs it does model (reentrancy, unchecked calls,
  divide-before-multiply).
- SaferICO is pattern-based. On SmartBugs curated it catches 121 of 140, weakest
  on denial of service (2 of 6), front-running (1 of 4) and access control
  (10 of 18). Slither and Aderyn read a real AST and will be more exact on
  control flow; neither publishes a comparable benchmark, and Aderyn was not
  measured here.
- On audited code, 6% of files still carry a critical after the precision
  pass (12 criticals across 184 files). That is down from 37%, and it is not
  zero.

## Sources

- Slither: <https://raw.githubusercontent.com/crytic/slither/0.11.6/README.md>,
  usage and triage: <https://secure-contracts.com/program-analysis/slither/docs/src/Usage.html>
- Aderyn: <https://raw.githubusercontent.com/Cyfrin/aderyn/dev/README.md>
- SolidityScan: <https://www.xpay.sh/saas-pricing/solidityscan/>
- AuditAgent: <https://docs.auditagent.nethermind.io/pricing/scan-pricing>

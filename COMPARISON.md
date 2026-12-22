# saferico-cli next to the other Solidity scanners

Facts about other tools come from their own public pages, read on 2026-12-22
(links below). Accuracy numbers for SaferICO are in
[bench/RESULTS.md](bench/RESULTS.md); Slither's on the same labelled files come
from the CI job `SaferICO vs Slither` ([bench/compare.mjs](bench/compare.mjs)),
which installs Slither and solc and prints both every run.

## Features

| | saferico-cli 1.4 | Slither | Aderyn | SolidityScan | Nethermind AuditAgent |
| --- | --- | --- | --- | --- | --- |
| Price | free, MIT CLI | free, AGPLv3 | free, GPL-3.0 | sales-led, "starts at $29.99" | $0.05 per billable line; $50 free credit |
| Where your code goes | stays on your machine | stays on your machine | stays on your machine | their service | their service |
| Needs a compile | no | yes (solc AST; Foundry/Hardhat for imports) | uses its own AST backend | no | no |
| Detectors | 201 engine + 14 local | about 100 | listed on its site | not stated here | AI review |
| Inline suppression | `saferico-disable-next-line`, `-line`, `-file`, `-start/-end`, with a reason | `slither-disable-next-line`, `-start/-end` | not documented in its README | — | — |
| Triage / baseline | `.saferico-ignore.json` with required reasons, `--write-baseline` | `--triage-mode`, `slither.db.json` | — | — | baseline scans free in CI |
| Only changed files | `--diff <ref>` | — | — | — | CI pull-request scans ($2 minimum) |
| Detector selection | `--only-detectors`, `--exclude-detectors` | `--detect`, `--exclude` | — | — | — |
| Reports | table, JSON, SARIF, Markdown, GitHub annotations | text, JSON, SARIF, Markdown checklist | Markdown, JSON, SARIF | PDF / web | web |
| Says what it removed and why | yes, every precision-pass drop with its rule | no | no | no | no |
| Second engine in the same run | Slither, with agreement marked | — | — | — | — |
| MCP server for agents | local, included | separate project | — | — | yes |

## Accuracy, said plainly

Measured on GitHub CI on 2026-12-22, same 27 labelled files and 15 clean
files, same scoring (bench/compare.mjs):

| Tool | Known bugs caught (medium+) | High/critical alarms on clean files |
| --- | --- | --- |
| saferico-cli 1.4 | **27 of 27** | **0** |
| SaferICO engine alone (`--raw`) | 20 of 27 | 19 |
| Slither 0.11.6 | 10 of 27 | 1 |

On SmartBugs curated (140 labelled bugs): saferico-cli 1.4 catches 138, the
engine alone 121. Slither was not run on SmartBugs (each file needs its own old
solc). Aderyn was not measured.

- Six of the 27 fixtures (the `y-` files) were written for the bug classes the
  1.4 detectors target, so this table is friendlier to SaferICO than an
  independent set would be. Slither's checks are matched to bug classes
  through the table in lib/slither.mjs; a Slither check that describes the bug
  under a name the table does not map is undercounted.
- Slither reads a real AST and is exact on the data flow it models; SaferICO is
  pattern-based with a precision pass. The SmartBugs gain in 1.4 is partly
  in-sample (see bench/RESULTS.md).
- On audited code, 5% of files still carry a critical (10 of 184), down from
  37%. Not zero.

## Sources

- Slither: <https://raw.githubusercontent.com/crytic/slither/0.11.6/README.md>,
  usage and triage: <https://secure-contracts.com/program-analysis/slither/docs/src/Usage.html>
- Aderyn: <https://raw.githubusercontent.com/Cyfrin/aderyn/dev/README.md>
- SolidityScan: <https://www.xpay.sh/saas-pricing/solidityscan/>
- AuditAgent: <https://docs.auditagent.nethermind.io/pricing/scan-pricing>

# saferico-cli next to the other Solidity scanners

Facts about other tools come from their own public pages, read on 2026-12-22 and 2026-12-23
(links below). Accuracy numbers for SaferICO are in
[bench/RESULTS.md](bench/RESULTS.md); Slither's on the same labelled files come
from the CI job `SaferICO vs Slither` ([bench/compare.mjs](bench/compare.mjs)),
which installs Slither and solc and prints both every run.

## Features

| | saferico-cli 1.5 | Slither | Aderyn | SolidityScan | Nethermind AuditAgent |
| --- | --- | --- | --- | --- | --- |
| Price | free, MIT CLI | free, AGPLv3 | free, GPL-3.0 | sales-led, "starts at $29.99" | $0.05 per billable line; $50 free credit |
| Where your code goes | stays on your machine | stays on your machine | stays on your machine | their service | their service |
| Needs a compile | no | yes (solc AST; Foundry/Hardhat for imports) | uses its own AST backend | no | no |
| Detectors | 201 engine + 14 local, 8 classes located per line | about 100 | listed on its site | not stated here | AI review |
| Inline suppression | `saferico-disable-next-line`, `-line`, `-file`, `-start/-end`, with a reason | `slither-disable-next-line`, `-start/-end` | not documented in its README | — | — |
| Triage / baseline | `.saferico-ignore.json` with required reasons, `--write-baseline` | `--triage-mode`, `slither.db.json` | — | — | baseline scans free in CI |
| Only changed files | `--diff <ref>` | — | — | — | CI pull-request scans ($2 minimum) |
| Detector selection | `--only-detectors`, `--exclude-detectors` | `--detect`, `--exclude` | — | — | — |
| Reports | table, JSON, SARIF, Markdown, GitHub annotations | text, JSON, SARIF, Markdown checklist | Markdown, JSON, SARIF | PDF / web | web |
| Says what it removed and why | yes, every precision-pass drop with its rule | no | no | no | no |
| Every instance on its line | yes, `locations` per finding, SARIF `relatedLocations` | yes, one result per instance | yes | — | — |
| Second engine in the same run | Slither, with agreement marked | — | — | — | — |
| MCP server for agents | local, included | separate project | — | — | yes |

## Accuracy, said plainly

### SolidiFI: per bug, per line

SolidiFI (Ghaleb & Pattabiraman, ISSTA 2020) is the benchmark the static
analysis papers use: 9,369 bugs of seven types injected into 350 real
contracts, each logged with its line. A bug counts as found only when a
finding of its type points into its lines. Measured on GitHub CI on
2026-12-23 by the `SolidiFI — SaferICO vs Slither` job (bench/solidifi.mjs),
both tools on the same files in the same run:

| Bug type | Bugs | saferico-cli 1.5 (any / medium+) | Slither 0.11.6 (any / medium+) |
| --- | --- | --- | --- |
| Reentrancy | 1,343 | 100% / 29% | 82% / 24% |
| Unhandled exceptions | 1,374 | 94% / 94% | 55% / 55% |
| Unprotected ether send | 1,266 | 100% / 100% | 83% / 83% |
| Timestamp dependency | 1,381 | 82% / 82% | 66% / 0% |
| Transaction ordering | 1,336 | 100% / 100% | 0% / 0% |
| Overflow / underflow | 1,333 | 100% / 100% | 17% / 17% |
| tx.origin | 1,336 | 100% / 100% | 82% / 82% |
| **All** | **9,369** | **97% / 86%** | **55% / 37%** |

Slither could not compile 56 of the 350 contracts, and those score zero for
it. On the 294 it did compile (7,677 bugs), saferico-cli finds 97% (86% at
medium or above) and Slither 67% (45%).

- Most send()/transfer() reentrancy is reported at low (SFC-0003): the
  2,300-gas stipend makes it hard to exploit today. Slither also reports it
  only as informational (`reentrancy-unlimited-gas`), so the medium+ column is
  close for both.
- Slither has no detector for transaction ordering, or for overflow in
  pre-0.8 code. Its `tautology` catches the injected `balance - value >= 0`.
  That is why its numbers there are 0% and 17%.
- Scoring is generous to Slither: a Slither finding counts when its whole
  function overlaps the bug's lines. A saferico-cli finding counts only for
  the exact lines it points at.
- SolidiFI measures recall. The 309 lines saferico-cli points at outside the
  injected bugs are in real Etherscan code, and some of them are real issues.
  The precision measures are the fixtures and the audited code below.

### Labelled fixtures

Measured on GitHub CI on 2026-12-22, same 27 labelled files and 15 clean
files, same scoring (bench/compare.mjs):

| Tool | Known bugs caught (medium+) | High/critical alarms on clean files |
| --- | --- | --- |
| saferico-cli 1.5 | **27 of 27** | **0** |
| SaferICO engine alone (`--raw`) | 20 of 27 | 19 |
| Slither 0.11.6 | 10 of 27 | 1 |

On SmartBugs curated (140 labelled bugs): saferico-cli 1.5 catches 138, the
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
- On audited code, 3% of files still carry a critical (6 of 184), down from
  37%. Not zero.

## Sources

- SolidiFI: <https://github.com/DependableSystemsLab/SolidiFI-benchmark> (pinned in bench/corpora.json)
- Slither: <https://raw.githubusercontent.com/crytic/slither/0.11.6/README.md>,
  usage and triage: <https://secure-contracts.com/program-analysis/slither/docs/src/Usage.html>
- Aderyn: <https://raw.githubusercontent.com/Cyfrin/aderyn/dev/README.md>
- SolidityScan: <https://www.xpay.sh/saas-pricing/solidityscan/>
- AuditAgent: <https://docs.auditagent.nethermind.io/pricing/scan-pricing>

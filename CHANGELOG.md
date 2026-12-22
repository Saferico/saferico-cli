# Changelog

## 1.3.0 — 2026-12-22

Accuracy, measured (bench/RESULTS.md, engine 2026.12.17):

- Criticals on audited code (OpenZeppelin 5.0.2, Safe 1.4.1, Uniswap v2/v3
  core, solmate): files with a critical 68 of 184 → 11; critical findings
  112 → 12. Safe 36 → 2.
- Labelled fixtures: 19 of 21 → 21 of 21 caught; high alarms on clean files
  14 → 4. SmartBugs curated unchanged at 121 of 140.

Added

- **Precision pass** (`lib/precision.mjs`): 46 evidence rules that remove or
  downgrade findings the source disproves. Follows inheritance across the
  files of one scan. Every change is listed with rule and reason. `--raw`
  turns it off.
- **Local detectors** (`lib/local.mjs`): SAFE-0026 ignored low-level call
  result, SAFE-0017 division before multiplication, SAFE-0068 payout of the
  caller's balance with no debit.
- Inline suppressions (`saferico-disable-next-line`, `-line`, `-file`,
  `-start`/`-end`), `.saferico-ignore.json`, and baselines
  (`--write-baseline`, `.saferico-baseline.json`). Same formats as
  saferico-audit-mcp. Suppressed findings stay in every report and go to SARIF
  as suppressed results.
- `--diff <git-ref>`: report only changed `.sol` files.
- `--format markdown|github`, `--markdown <file>`, `--min-severity`,
  `--only-detectors`, `--exclude-detectors`.
- `saferico detectors`, `saferico init`.
- Each finding carries `confidence` (`located` / `file-level`) and, where it
  names a line, the `snippet` of that line.
- `npm test` (48 offline tests) and `npm run bench` / `bench:raw` /
  `compare`; CI runs the bench as a gate and Slither side by side.

Fixed

- SARIF tags were written as `SWC-SWC-104` / `CWE-CWE-252`.
- `saferico detectors | head` no longer prints an EPIPE stack trace.
- The local MCP server's `scan_path` now honours the team's suppressions and
  baseline, like the CLI.

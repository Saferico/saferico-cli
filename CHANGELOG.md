# Changelog

## 1.5.1 — 2026-12-23

Security. 1.3.0 through 1.5.0 were built on 1.2.1 and lost the fixes made
in 1.2.2; they are back, with tests (`test/hardening.test.mjs`) that fail on
1.5.0.

- `saferico.json` can no longer choose where the engine is downloaded from.
  The config file sits in the repository under review, and the engine's hash
  is checked against a manifest served by that same origin, so a pull request
  could pick both the code and the hash vouching for it, and that code ran on
  the CI runner. `SAFERICO_ORIGIN` in the environment still works.
- Paths from the config file (`output`, `sarif`, `markdown`, `baseline`,
  `ignoreFile`) must stay inside the current directory; a pull request could
  otherwise overwrite any file the CI user can write. Paths typed on the
  command line are not restricted.
- `saferico scan … | head` under `set -o pipefail` exited 0 when the reader
  closed the pipe, so a scan with high findings passed CI. The closed pipe is
  now ignored and the gate's own exit code stands.
- A scan cut short by `--max-files` (or the depth limit), or with a file the
  engine could not analyse, is `incomplete` (exit 2), not a pass. `skill`
  does the same for skipped or truncated input.
- The scan target is the first positional argument: `saferico scan --slither
  ./contracts` scanned the current directory. `--write-baseline` takes an
  optional `.json` name; anything else after it is the target.
- `--quiet` silences progress, never the result.

## 1.5.0 — 2026-12-22

Accuracy (engine 2026.12.17, measured locally; CI reruns it):

- SolidiFI per-bug recall, 9,369 injected bugs: 10% → 97% at any severity,
  86% at medium or above (reentrancy, unchecked calls, unprotected payouts,
  ordering, overflow and tx.origin each 94–100% at any severity; timestamp
  82%, the rest being deploy-time `= block.timestamp` initialisers this does
  not flag).
- Audited code: 10 → 6 of 184 files with a critical (3%), 18 → 14 with any
  high. Fixtures 27 of 27 with 0 clean alarms and SmartBugs 138 of 140 are
  unchanged.

Added

- `lib/locate.mjs`: every instance of eight classes on its own line, listed
  under each finding's `locations`, in the table, as SARIF
  `relatedLocations` and in GitHub annotations. A class with no finding gets
  one per function, through the precision pass.
- SFC-0003, low: state written after a send()/transfer().
- `bench/solidifi.mjs` and two CI jobs: SolidiFI recall, gated at 80%, and the
  same run with Slither installed.
- Precision rule `pure-math-library`: SAFE-0016 in a library of internal pure
  functions is medium, not critical.
- `scripts/engine-pack.mjs` builds the precision pass and the local detectors
  as one plain-script block for the hosted engine.

Fixed

- The precision pass followed `msg.sender.transfer(x)` into the contract's own
  ERC-20 `transfer()`, read its `msg.sender` as an access check, and dropped
  real unprotected payouts. Member calls no longer resolve to own functions.
- `address payable` state variables were not seen as state, so checks that
  need the contract's state (checks-effects-interactions, ordering) missed them.
- The CLI asks the engine for its raw answer (`analyze(src, {raw: true})`)
  and applies its own pass with the cross-file index; older engines ignore
  the argument.

## 1.4.0 — 2026-12-22

Accuracy (bench/RESULTS.md, engine 2026.12.17):

- SmartBugs curated 121 → 138 of 140 (denial of service 2 → 6 of 6,
  front-running 1 → 4 of 4, access control 10 → 17 of 18, reentrancy 31 of 31,
  arithmetic 15 of 15).
- Fixtures 27 of 27 caught, 0 high alarms on 15 clean files (six new
  vulnerable/fixed pairs added).
- Audited code: 10 of 184 files with a critical (5%), 18 with any high.

Added

- `lib/local-logic.mjs`: eleven detectors for unguarded authority writes and
  misnamed constructors, pre-0.6 array-length storage writes (SFC-0001),
  inverted balance checks (SFC-0002), push-refund DoS, storage-growing loops,
  preimage rewards, plaintext game picks, reward order dependence, modifier
  callbacks, cross-function reentrancy, and raw multiplication in SafeMath
  contracts. Each tested caught/silent on a vulnerable/fixed pair.
- Precision rules: no division → no rounding (SAFE-0018); a single immutable
  asset downgrades fee-on-transfer to medium; a fully guarded signature check
  clears SAFE-0047; a scalar used-flag counts as a debit; SAFE-0049 needs a
  Merkle proof; reward accounting needs accrual, not the word "reward";
  `super.f()` into a guarded parent counts as a caller check.
- `bench/run.mjs --min-smartbugs`; CI now gates SmartBugs at 95% and clean
  alarms at 1.

Fixed

- A one-shot `require(x == address(0))` initialiser guard was not recognised.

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

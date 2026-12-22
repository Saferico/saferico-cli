# saferico

[![CI](https://github.com/Saferico/saferico-cli/actions/workflows/ci.yml/badge.svg)](https://github.com/Saferico/saferico-cli/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/saferico)](https://www.npmjs.com/package/saferico)
[![node](https://img.shields.io/node/v/saferico)](https://www.npmjs.com/package/saferico)
[![dependencies](https://img.shields.io/badge/dependencies-0-brightgreen)](package.json)

Solidity security scanning with **201 detectors that run on your machine**.
Your source code is never uploaded.

```bash
npx saferico scan ./contracts
```

That is the whole quick start. No account, no API key, no signup — the detector
engine is downloaded from saferico.com, verified against a published SHA-256,
and executed locally in a sandboxed VM context.

**Accuracy, measured** (engine 2026.12.17, details in [bench/RESULTS.md](bench/RESULTS.md)):
138 of 140 labelled bugs on SmartBugs curated (the engine alone: 121), 27 of 27
on the bench fixtures with no high alarm on the 15 clean ones, and criticals on
audited code (OpenZeppelin, Safe, Uniswap, solmate) cut from 37% of files to
5%. Every finding the precision pass removes is listed with its reason; `--raw`
shows the engine alone.

---

## Why local

The audit needs far more CPU than an edge request may use, and — more
importantly — sending a client's unreleased contracts to a third party to find
out whether they are safe is a strange thing to ask. So the heavy engine runs
where the code already is: your laptop, your CI runner, your agent's process.

What leaves your machine: one HTTPS request for the engine files.
What does not: your source, your findings, your file names.

## Commands

```bash
saferico scan [path]     # audit every .sol under path (default: .)
saferico skill [path]    # review agent skills and MCP configs under path
saferico mcp             # local MCP server on stdio, for AI agents
saferico engines         # list published engine versions
saferico detectors       # every detector: id, severity, title
saferico init            # a starter saferico.json for this repo
saferico version
```

### Scan options

| Flag | Meaning |
| --- | --- |
| `--fail-on <sev>` | `critical` \| `high` \| `medium` \| `low` \| `none` (default `high`) |
| `--json` | print the full result as JSON instead of a table |
| `--output <file>` | write the JSON result to a file |
| `--sarif <file>` | write SARIF 2.1.0 for GitHub code scanning |
| `--engine-version <v>` | pin the engine for a reproducible scan |
| `--exclude <a,b>` | extra globs (`lib/**`, `**/mocks/**`) or plain path fragments (`test/`) to skip |
| `--max-files <n>` | stop after n files (default 400) |
| `--config <file>` | read options from JSON (CLI flags win) |
| `--slither` | also run [Slither](https://github.com/crytic/slither) here and mark every finding both engines agree on |
| `--slither-required` | same, but exit 2 if Slither cannot run |
| `--slither-gate <add\|off>` | `add`: Slither-only findings count toward `--fail-on` (default) · `off`: report only |
| `--format <f>` | `table` (default) \| `json` \| `markdown` \| `github` (annotations on the PR diff, no SARIF upload needed) |
| `--markdown <file>` | also write a Markdown report for a PR, an issue or a contest submission |
| `--min-severity <sev>` | only *show* findings at or above this; the gate still reads all of them |
| `--only-detectors <a,b>` / `--exclude-detectors <a,b>` | keep or drop detector ids (`saferico detectors` lists them) |
| `--diff <git-ref>` | report only `.sol` files changed since the ref (e.g. `origin/main`); unchanged parents are still read |
| `--write-baseline [file]` | record today's findings; later scans fail only on new ones |
| `--baseline <file>` / `--ignore-file <file>` | use these instead of the nearest `.saferico-baseline.json` / `.saferico-ignore.json` |
| `--no-ignore` | ignore inline comments, the ignore file and the baseline |
| `--raw` | the engine alone: no precision pass, no local detectors — for comparing, never for gating |
| `--quiet` / `--verbose` | less / more progress on stderr |

### Skill options

`saferico skill` reads the `.md`, `.json`, `.yaml` and `.toml` files an agent treats
as instructions or configuration — skill files, MCP server configs, tool permissions —
and reports what an attacker could do with them. It makes **no network request at all**:
the rules are compiled into this package, so nothing is uploaded and no key is needed.

| Flag | Meaning |
| --- | --- |
| `--fail-on <sev>` | `critical` \| `high` \| `medium` \| `low` \| `none` (default `critical`) |
| `--json` | print the full result as JSON instead of a report |
| `--max-files <n>` | stop after n files (default 200) |

The default gate is `critical`, not `high` as in `scan`. The two commands measure
different things: a high-severity Solidity finding is a bug in code that is supposed
to be correct, while a high here is very often a decision somebody made on purpose —
a wildcard permission in their own private tooling, a documented "without asking".
Failing every build on those gets the check switched off within a week, and a check
that is switched off protects nothing.

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | clean, or findings below the gate |
| `1` | the gate was crossed — the build should fail |
| `2` | the tool could not run (bad path, unreachable engine, bad arguments) |

## The precision pass

The engine matches patterns, and audited code is full of the same patterns
with the guard right next to them: an interface that declares `mint` with no
body, an `internal` helper behind a guarded caller, a withdraw that burns the
shares it pays out, a pre-0.8 file that does no arithmetic at all. After the
engine runs, this package reads the source and takes back what the source
itself disproves — 51 rules, each needing evidence in the scanned text, never a
guess from a name. Parent contracts in the same scan count, so a modifier
inherited from another file is seen.

Nothing is silent. Every removed or downgraded finding is listed with the rule
and the reason under `precision` in the JSON, in the Markdown report, and
counted in the table. `--raw` turns the pass off.

Fourteen detectors also run **in this package**, for bug classes the bench
showed the engine weakest on. They report the engine's ids (two new ones,
`SFC-0001` and `SFC-0002`, have no engine equivalent) and carry
`"source": "saferico-cli"`:

| Id | Finds |
| --- | --- |
| SAFE-0026 | a low-level call whose success flag is ignored |
| SAFE-0017 | division before multiplication |
| SAFE-0068 | paying out the caller's balance without debiting it |
| SAFE-0006 | anyone can write the variable the contract checks callers against (incl. misnamed constructors) |
| SFC-0001 | a public function shrinks or caller-sizes a storage array (pre-0.6 arbitrary storage write) |
| SFC-0002 | an inverted balance check before a debit |
| SAFE-0037 | refunding the previous leader in a way that reverts if they refuse (auction DoS) |
| SAFE-0244 | a loop that grows storage, bounded by a large constant or the caller's count |
| SAFE-0252 | a reward for a hash preimage, or players' picks stored in the clear (front-running) |
| SAFE-0057 | a payout the owner can change in a transaction mined first |
| SAFE-0005 | a modifier that calls back into msg.sender before the body runs |
| SAFE-0002 | a function that calls a value-sending sibling and updates its own state after |
| SAFE-0016 | a raw `*` that sets the debited amount in a SafeMath contract (the BEC token bug) |

## Every instance, on its line

The engine reports per class: "this contract has an unchecked send". This
package then finds every instance of the classes where an instance is a
statement you can point at, and lists them under the finding's `locations`:

| Class | An instance is |
| --- | --- |
| reentrancy (SAFE-0001) | a low-level call that pays ether before the function writes state |
| SFC-0003, low | the same with send() or transfer(): the 2,300-gas stipend makes it hard to exploit today, not impossible |
| unchecked call (SAFE-0026) | a send() or call() whose result is discarded, never read, or checked by an empty or always-true branch |
| unprotected payout (SAFE-0006) | a public function that pays a fixed amount, or the contract's balance, to its caller or a parameter, with no access check and no per-caller accounting |
| timestamp (SAFE-0065) | a comparison or modulo on the block timestamp, also through a local |
| ordering (SAFE-0057) | a payout to, or of, a state variable another public function sets, and that setter |
| overflow (SAFE-0016) | raw `+ - *` before 0.8, outside SafeMath, with no bound check on it |
| tx.origin (SAFE-0007) | tx.origin compared for authority (not the EOA check against msg.sender) |

The table prints them (`also at lines …`), SARIF carries them as
`relatedLocations` so the Security tab steps through them under one alert,
and the GitHub annotation names them. Where no finding describes a class yet,
each function with an instance gets its own finding, and that finding goes
through the precision pass like any other, so a guard next to the shape still
counts. An overflow instance never becomes a new critical: where the engine
said nothing, it is a medium.

On SolidiFI, the benchmark the static-analysis papers use (9,369 bugs injected
into 350 contracts, each with its line), this takes per-bug recall from 10% to
97% at any severity and 86% at medium or above; bench/solidifi.mjs reproduces
it, and CI runs Slither on the same files.

## Reviewed findings, baselines and diff scans

A team that cannot mark a finding "reviewed, not a bug" stops reading the
scanner. Three ways, the same formats as `saferico-audit-mcp`:

```solidity
// saferico-disable-next-line SAFE-0006 -- owner is a timelock
function setFee(uint256 f) external { ... }

// saferico-disable-start SAFE-0016 -- vendored 0.7 math, reviewed
...
// saferico-disable-end SAFE-0016
```

`saferico-disable-line` works as a trailing comment, `saferico-disable-file`
covers a file. A `.saferico-ignore.json` holds entries by detector, file glob
and function, each with a required reason. And a baseline lets a legacy repo
gate only what is new:

```bash
npx saferico scan ./contracts --write-baseline   # commit .saferico-baseline.json
npx saferico scan ./contracts --fail-on high     # fails only on NEW findings
npx saferico scan ./contracts --diff origin/main # only the files this PR changed
```

Suppressed findings leave the gate and stay in every report with who
suppressed them and why — in SARIF as suppressed results, which GitHub shows
as dismissed with the justification.

## Reproducible scans

A security gate that cannot tell "the code changed" from "the detectors changed"
is not much of a gate. Every engine release is archived and hashed:

```bash
saferico engines                                  # what exists
saferico scan ./contracts --engine-version 2026.09.01
```

Pinned or not, every downloaded file is checked against the SHA-256 published in
`https://saferico.com/engine/manifest.json`. A mismatch is a hard refusal, not a
warning: this tool downloads code and runs it, so "we could not verify it"
must never be the same outcome as "it verified".

An unknown version is an error — a pin that silently stops pinning is worse than
no pin.

## In CI

```yaml
- name: SaferICO security scan
  run: npx saferico scan ./contracts --sarif saferico.sarif --fail-on high

- name: Upload to code scanning
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: saferico.sarif
```

Pin `--engine-version` on a release branch when you need byte-identical results.

No GitHub Advanced Security? Annotations need nothing but the log:

```yaml
- run: npx saferico scan ./contracts --diff origin/${{ github.base_ref }} --format github --fail-on high
```

## A second engine: Slither

```bash
pipx install slither-analyzer        # once
npx saferico scan ./contracts --slither
```

[Slither](https://github.com/crytic/slither) (Trail of Bits) runs on your machine
next to the SaferICO engine, over the same files, and every finding both engines
found independently is marked `✓ also found by Slither`. Nothing is uploaded and
nothing new is required from SaferICO — Slither is free software running where
the scan already runs.

- **Confirmed means confirmed.** A pair needs the same file, a Slither check that
  describes that exact issue (an explicit table, not a guess from titles), and
  the same function or lines. Everything else is labelled single-engine.
- **Compiling.** A Foundry / Hardhat / Truffle / Brownie project is compiled the
  way it compiles itself, so `forge` or `node_modules` must be present. Plain
  `.sol` files get the solc their pragma asks for, downloaded from
  binaries.soliditylang.org and checked against its published sha-256.
- **Installing.** On a CI runner (`CI=true`) Slither is installed on demand
  with `pipx`, else into a private virtualenv in the temp dir. On your own
  machine it is never installed for you — you get the one command instead.
- **Never silent.** `--slither` without a working Slither still scans, and says
  plainly at the top and bottom of the report that only one engine ran.
  `--slither-required` exits 2 instead.
- **SARIF** carries Slither as its own tool, with only the findings it reported
  alone, so a confirmed pair is one alert in your Security tab, not two.

```yaml
- run: pipx install slither-analyzer
- run: npx saferico scan ./contracts --slither --sarif saferico.sarif --fail-on high
```

## MCP server (local)

Gives an AI agent the full audit, locally:

```json
{
  "mcpServers": {
    "saferico": { "command": "npx", "args": ["-y", "saferico", "mcp"] }
  }
}
```

Tools: `scan_path`, `scan_source`, `engine_info`. No API key, nothing uploaded.

There is also a **hosted** MCP server at `https://saferico.com/mcp` for the
lightweight on-chain reads (token facts, honeypot simulation, explorer
verification status, deployed-bytecode analysis, balances, gas). That one needs
an API key; this one does not, and this one is the only one that can run the
201 detectors.

## Programmatic use

```js
import { scanPath, scanSource } from "saferico";

const result = await scanPath("./contracts", { failOn: "high" });
console.log(result.counts, result.gate.verdict);
```

## Configuration file

`saferico.json` in the working directory:

```json
{
  "path": "./contracts",
  "failOn": "high",
  "engineVersion": "2026.09.01",
  "exclude": ["test/", "script/"],
  "maxFiles": 400,
  "slither": true,
  "slitherGate": "add",
  "excludeDetectors": ["SAFE-0138"],
  "minSeverity": "low",
  "markdown": "saferico-report.md"
}
```

`npx saferico init` writes a starter one.

## Dependencies

None. A security tool that pulls a dependency tree onto the machine it is
auditing is arguing against itself.

## Licence

MIT — see [LICENSE](LICENSE).

The MIT grant covers **this package**: the command line, the local MCP server
and the scanning harness. It does **not** cover the detector engine
(`sfi-engine.js`, `scan-safedb.js`), which is not distributed here — it is
downloaded from saferico.com at run time, verified against a published SHA-256,
and remains the property of SaferICO. See [NOTICE](NOTICE).

## How this is tested

CI runs on Node 18, 20 and 22, and **once a day on a schedule** — because the
detector engine is not in this repository. It is downloaded at run time, so this
package can break without a commit here; the daily run is the canary on that.

Each run first runs `npm test` — the precision pass rule by rule (every drop
rule next to the case it must keep), the local detectors, suppressions,
baselines, reports, and the CLI end to end against a fake engine served from
127.0.0.1, all offline. Then it installs from a packed tarball (what a user
actually receives, which catches a missing entry in `files`), audits a
deliberately broken contract in `test/contracts/` and asserts the findings, the
exit code, the SARIF output, the local MCP tool list, and that the dependency
count is still zero.

A second job runs the accuracy bench against the live engine and fails if a
labelled bug is lost, if SmartBugs recall drops below 95%, if more than 8% of
audited files carry a critical, or if the clean fixtures get more than one high
alarm. A third runs Slither on the same
labelled files and prints both tools' numbers side by side
([bench/compare.mjs](bench/compare.mjs)). See also [COMPARISON.md](COMPARISON.md).

## Security

Found a vulnerability? See [SECURITY.md](SECURITY.md). Short version: email
support@saferico.com with SECURITY in the subject, and please do not open a
public issue.

## Limits

- Solidity only.
- Static analysis: it reads code, it does not execute contracts or simulate
  transactions. It will not find every bug, and a clean result is not a
  certificate.
- It describes risk and shows evidence. It never says a contract is "safe".

Docs: <https://saferico.com/docs> · Engine manifest:
<https://saferico.com/engine/manifest.json>

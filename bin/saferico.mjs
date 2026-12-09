#!/usr/bin/env node
/**
 * saferico — the command line.
 *
 *   npx saferico scan ./contracts
 *   npx saferico scan ./contracts --json --output report.json --fail-on high
 *   npx saferico scan ./contracts --engine-version 2026.09.01   (reproducible)
 *   npx saferico skill ./my-skill                               (agent config scan)
 *   npx saferico mcp                                            (local MCP server)
 *   npx saferico engines
 *
 * THE ONE PROMISE THIS TOOL MAKES
 * Your source never leaves this machine. The detectors are downloaded here and
 * run here; the only thing this process sends anywhere is a request for the
 * engine itself. There is no --upload flag and no telemetry.
 *
 * Zero dependencies, deliberately. A security tool that pulls a dependency tree
 * onto the machine it is auditing is arguing against itself.
 */
import fs from "node:fs";
import path from "node:path";
import { scanPath, engineInfo, table, toSarif, SEVERITIES, slitherMode, slitherGateMode } from "../lib/index.mjs";

const argv = process.argv.slice(2);
const cmd = argv[0];

/* ------------------------------ arguments ------------------------------ */

/* A value-taking flag with no value is a mistake, not a boolean.
 *
 * `--output` at the end of a line, or `--sarif --fail-on high`, used to return
 * `true`; the writer then checked `typeof outFile === "string"`, found false,
 * and wrote nothing while exiting 0. The next CI step tries to upload a SARIF
 * file that was never created and the error surfaces somewhere else entirely.
 * `needsValue` names the flags where that silence is expensive. */
const NEEDS_VALUE = new Set(["output", "sarif", "config", "fail-on", "engine-version", "max-files", "exclude", "path", "slither-gate"]);

function flag(name, fallback = null) {
  const i = argv.indexOf(`--${name}`);
  if (i < 0) return fallback;
  const next = argv[i + 1];
  if (next && !next.startsWith("--")) return next;
  if (NEEDS_VALUE.has(name)) die(`--${name} needs a value`, `e.g. --${name} <value>`);
  return true;
}
const has = (name) => argv.includes(`--${name}`);

/** A config file, so a repo can keep its policy next to its code. CLI wins. */
function readConfig() {
  const named = flag("config");
  const candidates = typeof named === "string" ? [named] : ["saferico.json", ".safericorc.json"];
  for (const file of candidates) {
    const abs = path.resolve(file);
    if (!fs.existsSync(abs)) {
      if (typeof named === "string") die(`Config file not found: ${file}`);
      continue;
    }
    try { return JSON.parse(fs.readFileSync(abs, "utf8")); }
    catch (e) { die(`Config file ${file} is not valid JSON: ${(e && e.message) || e}`); }
  }
  return {};
}

const QUIET = has("quiet");
const VERBOSE = has("verbose");

/* PROGRESS goes to stderr, the RESULT goes to stdout.
 *
 * Everything used to go to stderr, which made `saferico scan > report.txt`
 * produce a 0-byte file — the single most obvious thing a person tries after
 * reading the table, and it silently returned nothing. It is also the wrong
 * shape: --json has always written to stdout, so the two modes disagreed about
 * where a scan's answer lives.
 *
 * say()    — progress and file-written notices. stderr, so a pipe stays clean.
 * emit()   — the answer itself. stdout, so it can be redirected and read. */
function say(msg) { if (!QUIET) process.stderr.write(msg + "\n"); }
function emit(msg) { if (!QUIET) process.stdout.write(msg + "\n"); }
function log(msg) { if (VERBOSE && !QUIET) process.stderr.write(`  ${msg}\n`); }
function die(msg, detail) {
  process.stderr.write(`\nsaferico: ${msg}\n` + (detail ? `  ${detail}\n` : "") + "\n");
  process.exit(2);
}

/* -------------------------------- help --------------------------------- */

const HELP = `
saferico — Solidity security scanning that runs on your machine.

  saferico scan [path]        Audit every .sol under path (default: .)
  saferico skill [path]       Review agent skills and MCP configs under path
  saferico mcp                Start the local MCP server on stdio
  saferico engines            List published engine versions
  saferico version            Print versions and exit

Scan options
  --fail-on <severity>        critical | high | medium | low | none   (default: high)
  --json                      Print the full result as JSON instead of a table
  --output <file>             Write the JSON result to a file
  --sarif <file>              Write SARIF 2.1.0 for code scanning
  --engine-version <v>        Pin the detector engine (default: latest)
  --exclude <a,b>             Extra globs or path fragments to skip (lib/**, test/)
  --max-files <n>             Stop after n files (default: 400)
  --config <file>             Read options from a JSON file (CLI wins)
  --slither                   Also run Slither (Trail of Bits) here, and mark every
                              finding both engines agree on. Needs slither on PATH
                              (pipx install slither-analyzer); in CI it installs it.
  --slither-required          Same, but exit 2 if Slither cannot run
  --slither-gate <add|off>    add: Slither-only findings count toward --fail-on
                              (default) · off: report them, never fail on them
  --quiet                     Only the result; no progress
  --verbose                   Say what is happening

Skill options
  --fail-on <severity>        critical | high | medium | low | none   (default: critical)
  --json                      Print the full result as JSON instead of a report
  --max-files <n>             Stop after n files (default: 200)

  The skill command reads .md, .json, .yaml and .toml files an agent treats as
  instructions or configuration. It makes NO network request of any kind — the
  rules are compiled into this package, so nothing is uploaded and no key is
  needed.

Exit codes
  0  clean, or findings below the gate
  1  the gate was crossed — the build should fail
  2  the tool could not run (bad path, unreachable engine, bad arguments)

Your source is never uploaded. https://saferico.com/docs
`;

/* -------------------------------- scan --------------------------------- */

async function runScan() {
  const cfg = readConfig();
  const target = argv[1] && !argv[1].startsWith("--") ? argv[1] : (cfg.path || ".");

  const failOn = String(flag("fail-on", cfg.failOn || "high"));
  if (!SEVERITIES.includes(failOn) && failOn !== "none") {
    die(`--fail-on must be one of: ${SEVERITIES.join(", ")}, none`, `got "${failOn}"`);
  }

  const abs = path.resolve(target);
  if (!fs.existsSync(abs)) die(`No such path: ${target}`);

  const excludeRaw = flag("exclude", cfg.exclude || "");
  const exclude = Array.isArray(excludeRaw)
    ? excludeRaw
    : String(excludeRaw === true ? "" : excludeRaw).split(",").map((s) => s.trim()).filter(Boolean);

  const maxFilesRaw = flag("max-files", cfg.maxFiles);
  const maxFiles = maxFilesRaw && maxFilesRaw !== true ? Number(maxFilesRaw) : 400;
  if (!Number.isFinite(maxFiles) || maxFiles < 1) die("--max-files must be a positive number");

  /* Resolved BEFORE the scan. `--output` with no value is a mistake worth
     reporting in the first second, not after a four-hundred-file audit. */
  const outFile = flag("output", cfg.output);
  const sarifFile = flag("sarif", cfg.sarif);

  /* Slither: flag, then config, then environment — the same precedence as
     everything else here. Boolean flags are read with has(), never flag():
     `saferico scan --slither ./contracts` must not take the path as a value. */
  const slither = has("slither-required") ? "require"
    : has("slither") ? "on"
    : cfg.slither !== undefined ? (cfg.slither === true ? "on" : String(cfg.slither))
    : (process.env.SAFERICO_SLITHER || "off");
  if (!slitherMode(slither)) die(`slither must be on, require or off`, `got "${slither}"`);
  const slitherGate = String(flag("slither-gate", cfg.slitherGate || process.env.SAFERICO_SLITHER_GATE || "add"));
  if (!slitherGateMode(slitherGate)) die(`--slither-gate must be add or off`, `got "${slitherGate}"`);

  say("");
  say(`  scanning ${path.relative(process.cwd(), abs) || "."}`);

  let result;
  try {
    result = await scanPath(abs, {
      failOn,
      engineVersion: String(flag("engine-version", cfg.engineVersion || "latest")),
      origin: String(process.env.SAFERICO_ORIGIN || cfg.origin || "https://saferico.com"),
      exclude, maxFiles, onLog: log,
      slither, slitherGate,
    });
  } catch (e) {
    die((e && e.message) || String(e));
  }


  /* ⚠️ "No Solidity files" is a RESULT, not a reason to stop producing output.
   *
   * This used to print a sentence and exit(0) before the writers ran, so
   * `saferico scan --json | jq` received zero bytes and died on empty input —
   * on the one input where the tool had nothing to complain about. A machine
   * mode that is silent in a normal case is worse than one that errors: the
   * pipeline breaks somewhere else, days later, and the scanner looks fine.
   *
   * So every mode flows through the same exit: JSON gets a real (empty)
   * result, SARIF gets a valid empty run, and only the human view swaps the
   * table for a sentence. */
  if (has("json")) process.stdout.write(JSON.stringify(result, null, 2) + "\n");
  else if (!result.files) emit("\n  No Solidity files found. Nothing to audit.\n");
  else emit(table(result));

  if (typeof outFile === "string") {
    fs.writeFileSync(outFile, JSON.stringify(result, null, 2) + "\n");
    say(`  written: ${outFile}`);
  }
  if (typeof sarifFile === "string") {
    fs.writeFileSync(sarifFile, JSON.stringify(toSarif(result), null, 2) + "\n");
    say(`  written: ${sarifFile}`);
  }

  /* Set the code, do not call process.exit().
   *
   * process.stdout is asynchronous when it is a pipe, and process.exit() tears
   * the process down without draining it — so `saferico scan --json | jq` on a
   * result big enough to matter delivered a truncated document, and jq died on
   * a parse error that looks like a bug in the scanner's JSON. Letting the
   * event loop end naturally flushes the write first, and the exit code is the
   * same. */
  process.exitCode = result.gate.verdict === "fail" ? 1 : 0;
}

/* ------------------------------ dispatch ------------------------------- */

async function main() {
  if (!cmd || cmd === "help" || cmd === "--help" || cmd === "-h") {
    process.stdout.write(HELP);
    return;
  }

  if (cmd === "version" || cmd === "--version" || cmd === "-v") {
    const pkg = JSON.parse(fs.readFileSync(new URL("../package.json", import.meta.url), "utf8"));
    let engine = "unknown (offline)";
    try { engine = (await engineInfo()).latest; } catch (e) { /* offline is not an error here */ }
    process.stdout.write(`saferico ${pkg.version}\nengine  ${engine}\nnode    ${process.version}\n`);
    return;
  }

  if (cmd === "engines") {
    let info;
    try { info = await engineInfo({ origin: String(process.env.SAFERICO_ORIGIN || "https://saferico.com") }); }
    catch (e) { die((e && e.message) || String(e)); }
    if (has("json")) { process.stdout.write(JSON.stringify(info, null, 2) + "\n"); return; }
    process.stdout.write(`\n  latest: ${info.latest}\n\n`);
    for (const v of info.versions) process.stdout.write(`  ${v.version}   ${v.createdAt}\n`);
    process.stdout.write(`\n  ${info.note}\n\n`);
    return;
  }

  if (cmd === "mcp") {
    const { serve } = await import("../lib/mcp.mjs");
    await serve({
      origin: String(process.env.SAFERICO_ORIGIN || "https://saferico.com"),
      engineVersion: String(process.env.SAFERICO_ENGINE_VERSION || "latest"),
    });
    return;
  }

  if (cmd === "scan") return runScan();
  if (cmd === "skill") return runSkill();

  die(`Unknown command: ${cmd}`, "Run `saferico help` for the list.");
}

/* ------------------------------ skill scan ------------------------------ */

/**
 * Agent Config Scan over a directory.
 *
 * ⚠️ The default gate is CRITICAL, not `high` like `scan`. The two commands
 * measure different things: a high-severity Solidity finding is a bug in code
 * that is supposed to be correct, while a high here is very often a real
 * decision somebody made on purpose — a wildcard permission in their own
 * private tooling, a documented `without asking`. Failing every build on those
 * would get this command switched off in a week, and a check that is switched
 * off protects nothing. Criticals are the ones with no benign reading.
 */
async function runSkill() {
  const { scanTree, render, gate, DEFAULT_MAX_FILES } = await import("../lib/skill.mjs");

  const target = (argv[1] && !argv[1].startsWith("--")) ? argv[1] : (flag("path") || ".");
  const failOn = String(flag("fail-on", "critical")).toLowerCase();
  if (failOn !== "none" && !SEVERITIES.includes(failOn)) {
    die(`--fail-on must be one of ${SEVERITIES.join(", ")}, none — got "${failOn}"`);
  }
  const maxFiles = Number(flag("max-files", DEFAULT_MAX_FILES)) || DEFAULT_MAX_FILES;

  const res = scanTree(target, { maxFiles });
  if (!res.ok) die(res.detail || "The path could not be read.");

  if (has("json")) process.stdout.write(JSON.stringify(res, null, 2) + "\n");
  else process.stdout.write(render(res));

  /* process.exitCode, NOT process.exit() — the same defect `scan` had, in a
     command written after it was fixed there.

     process.stdout is asynchronous when it is a pipe, and process.exit() tears
     the process down without draining it. MEASURED on a 400-file tree:
     423,567 bytes when stdout is a file, 131,072 bytes — exactly one pipe
     buffer — through `| jq`, and the JSON does not parse. The regression test
     in scripts/agentqa.mjs now covers BOTH commands, because covering only the
     one that had the bug is how it came back. */
  process.exitCode = gate(res, failOn);
}

main().catch((e) => die((e && e.message) || String(e)));

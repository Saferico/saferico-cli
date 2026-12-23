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
import { execFileSync } from "node:child_process";
import { scanPath, engineInfo, table, toSarif, markdown, githubAnnotations, buildBaseline, loadEngine, SEVERITIES, slitherMode, slitherGateMode, BASELINE_FILE } from "../lib/index.mjs";
import { LOCAL_IDS, LOGIC_META } from "../lib/local.mjs";
import { CLASSES, LOCATE_META } from "../lib/locate.mjs";

const argv = process.argv.slice(2);

/* `saferico detectors | head` closes the pipe early; that is the reader saying
   "enough", not a crash worth a stack trace. The error is swallowed, NOT
   answered with process.exit(0): under `set -o pipefail` the pipeline's status
   is this process's, and exiting 0 here made `saferico scan | head` pass CI on
   a scan full of high findings. Returning lets the run finish and exit with
   the gate's own process.exitCode. */
process.stdout.on("error", (e) => { if (e && (e.code === "EPIPE" || e.code === "ERR_STREAM_DESTROYED")) return; throw e; });
const cmd = argv[0];

/* ------------------------------ arguments ------------------------------ */

/* A value-taking flag with no value is a mistake, not a boolean.
 *
 * `--output` at the end of a line, or `--sarif --fail-on high`, used to return
 * `true`; the writer then checked `typeof outFile === "string"`, found false,
 * and wrote nothing while exiting 0. The next CI step tries to upload a SARIF
 * file that was never created and the error surfaces somewhere else entirely.
 * `needsValue` names the flags where that silence is expensive. */
const NEEDS_VALUE = new Set(["output", "sarif", "config", "fail-on", "engine-version", "max-files", "exclude", "path", "slither-gate",
  "markdown", "only-detectors", "exclude-detectors", "ignore-file", "baseline", "diff", "min-severity", "format"]);

function flag(name, fallback = null) {
  const i = argv.indexOf(`--${name}`);
  if (i < 0) return fallback;
  const next = argv[i + 1];
  if (next && !next.startsWith("--")) return next;
  if (NEEDS_VALUE.has(name)) die(`--${name} needs a value`, `e.g. --${name} <value>`);
  return true;
}
const has = (name) => argv.includes(`--${name}`);

/* The target is the first argument after the command that is neither a flag
   nor the value of a value-taking flag. `argv[1]` alone made
   `saferico scan --slither ./contracts` — the example in this very file —
   scan the current directory instead of ./contracts. */
function positional() {
  for (let i = 1; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith("--")) {
      if (NEEDS_VALUE.has(a.slice(2))) i++;
      /* --write-baseline takes an OPTIONAL file name: a following .json is its
         value, anything else is the scan target. */
      else if (a === "--write-baseline" && /\.json$/i.test(argv[i + 1] || "")) i++;
      continue;
    }
    return a;
  }
  return null;
}

/* A path that came from a CONFIG FILE must stay inside the directory being
   scanned. The config file lives in the repository under review, so it is
   the reviewed party's input: `"output": "/home/runner/.bashrc"` would have
   let a pull request overwrite any file the CI user can write. A path typed
   on the command line is the operator's choice and is not restricted. */
function insideCwd(p, key) {
  if (typeof p !== "string") return p;
  const abs = path.resolve(p);
  const rel = path.relative(process.cwd(), abs);
  if (rel.startsWith("..") || path.isAbsolute(rel)) die(`"${key}" in the config file must be a path inside this directory`, `got "${p}"`);
  return abs;
}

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
/* --quiet silences progress, never the answer: the help text promises "only
   the result", and a quiet run that printed nothing at all was useless. */
function emit(msg) { process.stdout.write(msg + "\n"); }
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
  saferico detectors          List every detector: id, severity, title
  saferico init               Write a starter saferico.json in this directory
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
  --format <f>                table (default) | json | markdown | github
                              github prints ::error annotations a GitHub Actions
                              log turns into comments on the pull request
  --markdown <file>           Also write a Markdown report (PR, issue, contest)
  --min-severity <sev>        Only SHOW findings at or above this; the gate still
                              reads everything
  --only-detectors <a,b>      Run the scan, keep only these detector ids
  --exclude-detectors <a,b>   Drop these detector ids from the result
  --diff <git-ref>            Report only .sol files changed since <git-ref>
                              (e.g. origin/main); unchanged parents are still read
  --raw                       The engine alone: no precision pass, no local
                              detectors. For comparing, never for gating
  --ignore-file <file>        Use this ignore file instead of the nearest
                              .saferico-ignore.json
  --baseline <file>           Use this baseline instead of the nearest
                              .saferico-baseline.json
  --write-baseline [file]     Record today's findings as the baseline (default
                              .saferico-baseline.json); later scans fail only on
                              NEW findings
  --no-ignore                 Ignore inline comments, the ignore file and the baseline
  --quiet                     Only the result; no progress
  --verbose                   Say what is happening

Reviewed findings
  // saferico-disable-next-line SAFE-0012 -- owner is a timelock
  // saferico-disable-line SAFE-0012 -- …   (trailing, same line)
  // saferico-disable-file SAFE-0062 -- …   (whole file)
  A suppressed finding leaves the gate and stays in every report with its reason.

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
  const target = positional() || (cfg.path || ".");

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
  const outFile = has("output") ? flag("output") : insideCwd(cfg.output, "output");
  const sarifFile = has("sarif") ? flag("sarif") : insideCwd(cfg.sarif, "sarif");
  const mdFile = has("markdown") ? flag("markdown") : insideCwd(cfg.markdown, "markdown");
  const format = String(has("json") ? "json" : flag("format", cfg.format || "table"));
  if (!["table", "json", "markdown", "github"].includes(format)) die("--format must be table, json, markdown or github", `got "${format}"`);
  const minSeverity = String(flag("min-severity", cfg.minSeverity || "info"));
  if (!SEVERITIES.includes(minSeverity)) die(`--min-severity must be one of: ${SEVERITIES.join(", ")}`, `got "${minSeverity}"`);
  const list = (v) => (Array.isArray(v) ? v : String(v === true || v == null ? "" : v).split(",")).map((x) => String(x).trim()).filter(Boolean);
  const onlyDetectors = list(flag("only-detectors", cfg.onlyDetectors));
  const excludeDetectors = list(flag("exclude-detectors", cfg.excludeDetectors));
  for (const id of [...onlyDetectors, ...excludeDetectors]) {
    if (!/^SAFE-\d{4}$/i.test(id)) die(`Not a detector id: "${id}"`, "Ids look like SAFE-0006. `saferico detectors` lists them all.");
  }
  const raw = has("raw") || cfg.raw === true;
  const noIgnore = has("no-ignore") || cfg.ignore === false;
  const ignoreFile = has("ignore-file") ? flag("ignore-file") : insideCwd(cfg.ignoreFile, "ignoreFile");
  const baselineFile = has("baseline") ? flag("baseline") : insideCwd(cfg.baseline, "baseline");
  const writeBaseline = has("write-baseline")
    ? (() => { const i = argv.indexOf("--write-baseline"); const v = argv[i + 1]; return v && !v.startsWith("--") && v !== target ? v : BASELINE_FILE; })()
    : null;

  /* --diff: which .sol files changed since a ref. The ref is handed to git as
     ONE argv element after validation, never through a shell, and `--end-of-options`
     stops a ref that starts with a dash from being read as an option (the
     saferico-audit-mcp diff tool once let `--output=…` through and git wrote
     files). */
  let onlyFiles = null;
  const diffRef = flag("diff", cfg.diff);
  if (typeof diffRef === "string") {
    if (!/^[A-Za-z0-9_./~^@{}-]{1,200}$/.test(diffRef) || diffRef.startsWith("-")) die(`--diff needs a git ref such as origin/main`, `got "${diffRef}"`);
    let top, names;
    try {
      top = execFileSync("git", ["-C", abs.endsWith(".sol") ? path.dirname(abs) : abs, "rev-parse", "--show-toplevel"], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }).trim();
      names = execFileSync("git", ["-C", top, "diff", "--name-only", "--diff-filter=ACMR", "--end-of-options", diffRef, "--"], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], maxBuffer: 16 << 20 });
    } catch (e) {
      die(`--diff ${diffRef}: git could not compare against that ref`, String((e && e.stderr) || (e && e.message) || e).trim().split("\n")[0]);
    }
    onlyFiles = names.split("\n").map((x) => x.trim()).filter((x) => x.endsWith(".sol")).map((x) => path.join(top, x));
  }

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
      /* NEVER from the config file. saferico.json sits in the repository
         being scanned, and the engine's hash is checked against a manifest
         served from this same origin — so a pull request carrying
         {"origin": "https://evil"} chose both the code and the hash that
         vouched for it, and that code ran on the CI runner with its secrets.
         The operator can still point it elsewhere through the environment. */
      origin: String(process.env.SAFERICO_ORIGIN || "https://saferico.com"),
      exclude, maxFiles, onLog: log,
      slither, slitherGate,
      raw, onlyDetectors, excludeDetectors, onlyFiles,
      suppress: !noIgnore && !writeBaseline,
      ignoreFile: typeof ignoreFile === "string" ? ignoreFile : null,
      baseline: typeof baselineFile === "string" ? baselineFile : null,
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
  if (writeBaseline) {
    const doc = buildBaseline(result.findings, { engine: result.engine.version });
    fs.writeFileSync(writeBaseline, JSON.stringify(doc, null, 2) + "\n");
    say(`  baseline written: ${writeBaseline} (${doc.entries.length} entr${doc.entries.length === 1 ? "y" : "ies"}). Commit it; later scans fail only on new findings.`);
    process.exitCode = 0;
    return;
  }
  if (diffRef && typeof diffRef === "string") result.diff = { ref: diffRef, changedSolidity: onlyFiles.length };

  /* --min-severity hides, it does not forgive: the gate above already read
     every finding, and the JSON says how many were hidden. */
  const view = { ...result };
  if (minSeverity !== "info") {
    const cut = SEVERITIES.indexOf(minSeverity);
    view.findings = result.findings.filter((f) => SEVERITIES.indexOf(f.sev) <= cut);
    view.hiddenBelow = { minSeverity, count: result.findings.length - view.findings.length };
  }

  if (format === "json") process.stdout.write(JSON.stringify(view, null, 2) + "\n");
  else if (format === "markdown") process.stdout.write(markdown(view));
  else if (format === "github") process.stdout.write(githubAnnotations(view));
  else if (!result.files) emit(diffRef ? `\n  No changed Solidity files since ${diffRef}. Nothing to audit.\n` : "\n  No Solidity files found. Nothing to audit.\n");
  else emit(table(view));
  if (typeof mdFile === "string") {
    fs.writeFileSync(mdFile, markdown(view));
    say(`  written: ${mdFile}`);
  }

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
  if (result.gate.verdict === "incomplete") process.stderr.write(`\n  saferico: ${result.gate.reason}\n`);
  process.exitCode = result.gate.verdict === "fail" ? 1 : result.gate.verdict === "incomplete" ? 2 : 0;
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

  if (cmd === "detectors") {
    let loaded;
    try { loaded = await loadEngine({ version: String(flag("engine-version", "latest")), origin: String(process.env.SAFERICO_ORIGIN || "https://saferico.com") }); }
    catch (e) { die((e && e.message) || String(e)); }
    const db = loaded.db || {};
    const located = new Set(Object.values(CLASSES).flatMap((c) => c.ids));
    const all = { ...LOGIC_META, ...LOCATE_META, ...db };
    const rows = Object.entries(all).map(([id, d]) => ({ id, severity: d.s, category: d.c || null, title: d.t, swc: d.w || null, cwe: d.cwe || null,
      local: LOCAL_IDS.includes(id) || !db[id], located: located.has(id) }))
      .sort((a, b) => a.id.localeCompare(b.id));
    if (has("json")) { process.stdout.write(JSON.stringify({ engine: loaded.version, detectors: loaded.detectors, classes: rows }, null, 2) + "\n"); return; }
    process.stdout.write(`\n  engine ${loaded.version} · ${loaded.detectors} detectors over ${rows.length} vulnerability classes\n\n`);
    for (const r of rows) process.stdout.write(`  ${r.id}  ${String(r.severity).padEnd(8)} ${r.title}${r.local ? "  (+ local detector)" : ""}${r.located ? "  (every instance on its line)" : ""}\n`);
    process.stdout.write(`\n  Use an id with --only-detectors, --exclude-detectors or a saferico-disable comment.\n\n`);
    return;
  }

  if (cmd === "init") {
    const file = "saferico.json";
    if (fs.existsSync(file)) die(`${file} already exists here`, "Edit it, or delete it and run init again.");
    const cfg = {
      path: "contracts",
      failOn: "high",
      exclude: ["lib/**", "**/mocks/**", "test/**", "script/**"],
      sarif: "saferico.sarif",
      excludeDetectors: [],
    };
    for (const dir of ["src", "contracts"]) if (fs.existsSync(dir)) { cfg.path = dir; break; }
    fs.writeFileSync(file, JSON.stringify(cfg, null, 2) + "\n");
    process.stdout.write(`\n  wrote ${file} (scan path: ${cfg.path}). Run: npx saferico scan\n\n`);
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

  const target = positional() || (flag("path") || ".");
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

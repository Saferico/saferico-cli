/**
 * The programmatic API.
 *
 *   import { scanPath, scanSource, engineInfo } from "saferico";
 *
 * Everything here runs locally. Nothing uploads, nothing needs an API key, and
 * no result leaves the process unless the caller sends it somewhere.
 */
import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import { loadEngine, readManifest, DEFAULT_ORIGIN } from "./engine.mjs";
import { findSolidity, analyzeFiles, analyzeSource, MAX_FILES_DEFAULT } from "./scan.mjs";
import { gate, SEVERITIES, zeroCounts } from "./gate.mjs";
import { table, toSarif } from "./report.mjs";
import { slitherRun, slitherMerge, slitherMode, slitherGateMode } from "./slither.mjs";
import { applySuppressions, loadIgnoreFile, loadBaseline, buildBaseline, parseInline, IGNORE_FILE, BASELINE_FILE } from "./suppress.mjs";
import { markdown, githubAnnotations } from "./report.mjs";
import { refine, projectIndex } from "./precision.mjs";
import { localFindings } from "./local.mjs";

export { SEVERITIES, gate, table, toSarif, markdown, githubAnnotations, readManifest, DEFAULT_ORIGIN, loadEngine, slitherMode, slitherGateMode };
export { applySuppressions, loadIgnoreFile, loadBaseline, buildBaseline, parseInline, IGNORE_FILE, BASELINE_FILE, refine, projectIndex, localFindings };

const countsOf = (list) => {
  const c = zeroCounts();
  for (const f of list) c[SEVERITIES.includes(f.sev) ? f.sev : "info"]++;
  return c;
};

/** Keep only the detectors asked for, drop the ones excluded. Case-insensitive ids. */
function selectDetectors(findings, only = [], skip = []) {
  const norm = (l) => new Set((l || []).map((x) => String(x).trim().toUpperCase()).filter(Boolean));
  const o = norm(only), x = norm(skip);
  if (!o.size && !x.size) return { kept: findings, filtered: 0 };
  const kept = findings.filter((f) => (!o.size || o.has(String(f.id).toUpperCase())) && !x.has(String(f.id).toUpperCase()));
  return { kept, filtered: findings.length - kept.length };
}

/**
 * May this process install Slither by itself? Only on a machine that is thrown
 * away after the job. See slitherEnsure() in lib/slither.mjs for why a laptop
 * is never touched.
 */
function slitherMayInstall() {
  const o = String(process.env.SAFERICO_SLITHER_INSTALL || "").toLowerCase();
  if (o === "1" || o === "true") return true;
  if (o === "0" || o === "false") return false;
  return process.env.CI === "true" || process.env.GITHUB_ACTIONS === "true";
}

/** Scan a directory (or a single .sol file). */
export async function scanPath(target, {
  failOn = "high", engineVersion = "latest", origin = DEFAULT_ORIGIN,
  exclude = [], maxFiles = MAX_FILES_DEFAULT, engine = null, onLog = () => {},
  slither = "off", slitherGate = "add",
  raw = false, onlyDetectors = [], excludeDetectors = [],
  suppress = false, ignoreFile = null, baseline = null, onlyFiles = null,
} = {}) {
  const sMode = slitherMode(slither);
  if (!sMode) throw new Error(`slither must be on, require or off — got "${slither}"`);
  const sGate = slitherGateMode(slitherGate);
  if (!sGate) throw new Error(`slither gate must be add or off — got "${slitherGate}"`);
  const abs = path.resolve(target || ".");
  const loaded = engine || await loadEngine({ version: engineVersion, origin, onLog });

  const one = abs.endsWith(".sol");
  const all = one ? [abs] : findSolidity(abs, { root: abs, exclude, max: maxFiles });
  /* A diff scan reports only the files that changed, but reads the rest for
     inheritance, so a modifier in an unchanged parent is still evidence. */
  const wanted = onlyFiles ? new Set(onlyFiles.map((f) => path.resolve(f))) : null;
  const files = wanted ? all.filter((f) => wanted.has(path.resolve(f))) : all;
  onLog(`${files.length} Solidity file(s)${wanted ? ` changed, of ${all.length}` : ""}`);

  /* Paths in the report are relative to the DIRECTORY being scanned. When the
     target is a single file, the directory is its parent — passing the file
     itself made `path.relative(root, file)` return "", so every finding and
     every perFile row came back with `file: ""`. A SARIF result with an empty
     artifact location does not annotate anything in a code-review UI, so the
     single-file case looked like it worked and quietly annotated nothing. */
  const root = one ? path.dirname(abs) : abs;

  const started = Date.now();
  const result = files.length
    ? analyzeFiles(loaded.engine, files, { root, raw, db: loaded.db, context: wanted ? all : [] })
    : { counts: zeroCounts(), findings: [], perFile: [], score: null, files: 0, precision: { applied: !raw, dropped: [], downgraded: [] } };

  const sel = selectDetectors(result.findings, onlyDetectors, excludeDetectors);
  result.findings = sel.kept;
  if (sel.filtered) result.filteredByDetector = sel.filtered;

  /* Reviewed findings leave the gate, and stay in the report with the reason. */
  const warnings = [];
  if (suppress) {
    const ig = loadIgnoreFile(root, ignoreFile);
    const bl = baseline === false ? null : loadBaseline(root, typeof baseline === "string" ? baseline : null);
    warnings.push(...ig.warnings, ...((bl && bl.warnings) || []));
    const sources = {};
    for (const f of files) {
      const rel = path.relative(root, f).split(path.sep).join("/");
      try { sources[rel] = fs.readFileSync(f, "utf8"); } catch (e) { /* unreadable: no inline directives */ }
    }
    const out = applySuppressions(result.findings, { sources, rules: ig.rules, baseline: bl && bl.entries.length ? bl : null });
    result.findings = out.active;
    result.suppressed = out.suppressed;
    result.suppressionSources = { ignoreFile: ig.path, baseline: bl && bl.path, baselineCreated: bl && bl.created };
  }
  result.counts = countsOf(result.findings);

  /* The second engine. It reads the SAME files the first one did — the file
     list is handed over, not rediscovered — so "confirmed by both" compares two
     answers about one question. */
  let second = null;
  let gateCounts = result.counts;
  if (sMode !== "off" && files.length) {
    onLog("running Slither as a second engine");
    const sl = await slitherRun({
      root, files, workspace: process.cwd().startsWith(root) ? root : process.cwd(),
      install: slitherMayInstall(), log: onLog,
      solcCache: path.join(os.tmpdir(), "saferico-solc"),
      timeoutMs: Number(process.env.SAFERICO_SLITHER_TIMEOUT || 0) * 1000 || undefined,
    });
    if (!sl.ran && sMode === "require") {
      throw new Error(`Slither was required and did not run: ${sl.error}${sl.hint ? `\n  ${sl.hint}` : ""}`);
    }
    if (sl.ran) {
      const m = slitherMerge(result, sl, sGate);
      result.findings = m.findings;
      gateCounts = m.counts;
      second = {
        mode: sMode, gate: sGate, ran: true, version: sl.version, framework: sl.mode,
        installedBy: sl.installedBy, durationMs: sl.durationMs,
        findings: m.slitherFindings, slitherOnly: m.slitherOnly.length,
        confirmed: m.confirmed, confirmedSlither: m.confirmedSlither,
        counts: m.counts, errors: sl.errors, dropped: sl.dropped,
      };
    } else {
      second = { mode: sMode, gate: sGate, ran: false, error: sl.error, hint: sl.hint || null, errors: sl.errors || [] };
    }
  }

  return {
    ...result,
    target: abs,
    durationMs: Date.now() - started,
    engine: { version: loaded.version, createdAt: loaded.createdAt, detectors: loaded.detectors, vulnClasses: loaded.vulnClasses, sha256: loaded.sha256 },
    /* `counts` stays SaferICO's own, so nothing that already reads it changes
       meaning. When Slither ran with gate "add", the gate reads the combined
       counts and says so in `slither.counts`. */
    gate: incompleteGate(gate(gateCounts, failOn), all.truncated, result.perFile),
    failOn,
    ...(warnings.length ? { warnings } : {}),
    ...(all.truncated ? { truncated: true } : {}),
    ...(second ? { slither: second } : {}),
  };
}

/* A pass is a claim about every file. When the file list was cut short
   (--max-files, or a tree deeper than the walker goes) or the engine threw on
   a file, the scan did not read everything, so a pass becomes "incomplete" —
   the CLI exits 2, "could not run", rather than 0. A fail stays a fail. */
function incompleteGate(g, truncated, perFile = []) {
  if (g.verdict !== "pass" || /^No gate/.test(g.reason)) return g;
  const failed = perFile.filter((f) => f.failed).map((f) => f.file);
  if (!truncated && !failed.length) return g;
  return {
    verdict: "incomplete",
    reason: (truncated ? "The file list was cut short (raise --max-files or narrow the path). " : "")
      + (failed.length ? `The engine could not analyse ${failed.length} file(s): ${failed.slice(0, 5).join(", ")}. ` : "")
      + "Not reporting a pass for code that was not read.",
  };
}

/** Scan a string of Solidity — the path the MCP `scan_source` tool uses. */
export async function scanSource(source, {
  failOn = "high", engineVersion = "latest", origin = DEFAULT_ORIGIN,
  label = "source.sol", engine = null, onLog = () => {}, raw = false,
} = {}) {
  const loaded = engine || await loadEngine({ version: engineVersion, origin, onLog });
  const started = Date.now();
  const text = String(source || "");
  const one = analyzeSource(loaded.engine, text, label, { raw, db: loaded.db, project: raw ? null : projectIndex({ [label]: text }) });

  return {
    counts: one.counts,
    findings: one.findings,
    perFile: one.skipped ? [{ file: label, skipped: one.skipped }] : [{ file: label, contract: one.contract, loc: one.loc, counts: one.counts }],
    score: one.score,
    files: one.skipped ? 0 : 1,
    skipped: one.skipped || null,
    durationMs: Date.now() - started,
    engine: { version: loaded.version, createdAt: loaded.createdAt, detectors: loaded.detectors, vulnClasses: loaded.vulnClasses, sha256: loaded.sha256 },
    gate: gate(one.counts, failOn),
    failOn,
    precision: one.precision ? { applied: true, ...one.precision } : { applied: false },
  };
}

/** What engine versions exist, and which one is current. */
export async function engineInfo({ origin = DEFAULT_ORIGIN } = {}) {
  const m = await readManifest(origin);
  return {
    latest: m.latest,
    versions: (m.versions || []).map((v) => ({ version: v.version, createdAt: v.createdAt })),
    note: "Pin with --engine-version for a reproducible scan. Files are verified against the sha-256 published here.",
  };
}

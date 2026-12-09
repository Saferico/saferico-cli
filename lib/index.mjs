/**
 * The programmatic API.
 *
 *   import { scanPath, scanSource, engineInfo } from "saferico";
 *
 * Everything here runs locally. Nothing uploads, nothing needs an API key, and
 * no result leaves the process unless the caller sends it somewhere.
 */
import path from "node:path";
import os from "node:os";
import { loadEngine, readManifest, DEFAULT_ORIGIN } from "./engine.mjs";
import { findSolidity, analyzeFiles, analyzeSource, MAX_FILES_DEFAULT } from "./scan.mjs";
import { gate, SEVERITIES, zeroCounts } from "./gate.mjs";
import { table, toSarif } from "./report.mjs";
import { slitherRun, slitherMerge, slitherMode, slitherGateMode } from "./slither.mjs";

export { SEVERITIES, gate, table, toSarif, readManifest, DEFAULT_ORIGIN, loadEngine, slitherMode, slitherGateMode };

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
} = {}) {
  const sMode = slitherMode(slither);
  if (!sMode) throw new Error(`slither must be on, require or off — got "${slither}"`);
  const sGate = slitherGateMode(slitherGate);
  if (!sGate) throw new Error(`slither gate must be add or off — got "${slitherGate}"`);
  const abs = path.resolve(target || ".");
  const loaded = engine || await loadEngine({ version: engineVersion, origin, onLog });

  const one = abs.endsWith(".sol");
  const files = one ? [abs] : findSolidity(abs, { root: abs, exclude, max: maxFiles });
  onLog(`${files.length} Solidity file(s)`);

  /* Paths in the report are relative to the DIRECTORY being scanned. When the
     target is a single file, the directory is its parent — passing the file
     itself made `path.relative(root, file)` return "", so every finding and
     every perFile row came back with `file: ""`. A SARIF result with an empty
     artifact location does not annotate anything in a code-review UI, so the
     single-file case looked like it worked and quietly annotated nothing. */
  const root = one ? path.dirname(abs) : abs;

  const started = Date.now();
  const result = files.length
    ? analyzeFiles(loaded.engine, files, { root })
    : { counts: zeroCounts(), findings: [], perFile: [], score: null, files: 0 };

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
    gate: gate(gateCounts, failOn),
    failOn,
    ...(second ? { slither: second } : {}),
  };
}

/** Scan a string of Solidity — the path the MCP `scan_source` tool uses. */
export async function scanSource(source, {
  failOn = "high", engineVersion = "latest", origin = DEFAULT_ORIGIN,
  label = "source.sol", engine = null, onLog = () => {},
} = {}) {
  const loaded = engine || await loadEngine({ version: engineVersion, origin, onLog });
  const started = Date.now();
  const one = analyzeSource(loaded.engine, String(source || ""), label);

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

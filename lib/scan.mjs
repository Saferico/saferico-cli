/**
 * Finding Solidity and running the detectors over it — entirely locally.
 *
 * Nothing in this file talks to the network. The engine arrives already loaded
 * and verified (lib/engine.mjs); everything here reads files from disk and
 * returns an object. That separation is what lets `scan_source` in the MCP
 * server reuse the exact analysis path without touching the filesystem.
 */
import fs from "node:fs";
import path from "node:path";
import { SEVERITIES, zeroCounts } from "./gate.mjs";
import { refine, projectIndex } from "./precision.mjs";
import { localFindings } from "./local.mjs";
import { parse } from "./solidity.mjs";
import { locate, CLASSES, LOCATE_META } from "./locate.mjs";
import { ENGINE_FALLBACK } from "./local-logic.mjs";

/* Directories no audit should walk into. Build output and other people's code.
 *
 * `lib` is deliberately NOT here. Foundry vendors dependencies into lib/, but
 * plenty of projects keep their OWN contracts in src/lib/ or contracts/lib/ —
 * and skipping the directory outright meant those were never analysed, never
 * counted in `files`, and the gate passed over code the scanner had not read.
 * It also made the narrow /lib/(openzeppelin|forge-std|…)/ rule below dead
 * code: the broad skip fired first, so the intent to skip only vendored
 * libraries was never what shipped. The narrow rule is the intent; it now runs. */
export const SKIP_DIRS = new Set([
  "node_modules", ".git", "artifacts", "cache", "out", "build", "dist",
  "coverage", "typechain", "typechain-types", ".next", "forge-cache",
]);

/** Paths that are dependencies or test fixtures rather than the project's code. */
export const SKIP_PATTERNS = [
  /\/node_modules\//, /\/lib\/(openzeppelin|forge-std|solmate|ds-test)/i,
  /\/(mocks?|fixtures?)\//i,
];

export const MAX_FILES_DEFAULT = 400;

/**
 * Does an exclude pattern match this path?
 *
 * action.yml advertises "comma-separated globs" and both runners did
 * `rel.includes(pattern)` — so the description's own example, `lib/**,
 * node_modules/**`, excluded NOTHING: no path contains the literal characters
 * `**`. The user reads a config that looks applied, and the scan walks the
 * vendored dependencies it was told to skip.
 *
 *   `*`  any run of characters except `/`
 *   `**` any run of characters, `/` included
 *   `?`  exactly one character except `/`
 *
 * A pattern with no glob metacharacter keeps the old substring meaning, which
 * is what the CLI has always documented ("path fragments") and what configs in
 * the wild contain, so nothing that worked before stops working.
 */
export function excluded(rel, patterns) {
  for (const p of patterns) {
    if (!p) continue;
    // No glob metacharacter: keep the historical substring meaning, so every
    // config already in the wild (`test/`, `script/`) goes on working.
    if (!/[*?]/.test(p)) { if (rel.includes(p)) return true; continue; }

    let src = "";
    for (let i = 0; i < p.length; i++) {
      const c = p[i];
      if (c === "*" && p[i + 1] === "*") {
        // `a/**` and `**/a` both mean "any number of segments, including none".
        if (p[i + 2] === "/") { src += "(?:.*/)?"; i += 2; }
        else { src += ".*"; i += 1; }
      } else if (c === "*") src += "[^/]*";
      else if (c === "?") src += "[^/]";
      else src += c.replace(/[.+^${}()|[\]\\/]/g, "\\$&");
    }
    if (new RegExp("^" + src + "$").test(rel)) return true;
  }
  return false;
}

/**
 * A line number for a finding, or the top of the file.
 *
 * ⚠️ Never invent one. A wrong line puts a red mark on innocent code, and a
 * reviewer who finds one wrong mark stops trusting every other mark on the
 * page. Prefer the named function's declaration, then a "line N" the detector
 * stated itself, then line 1 — which reads as "somewhere in this file" rather
 * than as a false precision.
 */
export function lineFor(source, f) {
  if (f && f.fn) {
    const re = new RegExp(`function\\s+${String(f.fn).replace(/[^\w$]/g, "")}\\s*\\(`);
    const m = re.exec(source);
    if (m) return source.slice(0, m.index).split("\n").length;
  }
  const lm = /\bline\s+(\d+)\b/i.exec(String((f && f.detail) || ""));
  if (lm) {
    const n = Number(lm[1]);
    if (n > 0 && n <= source.split("\n").length) return n;
  }
  return 1;
}

/** Every .sol worth reviewing under `dir`, depth-limited and count-limited. */
export function findSolidity(dir, { root = dir, exclude = [], max = MAX_FILES_DEFAULT, out = [], depth = 0 } = {}) {
  /* Stopping early is recorded on the list itself (`out.truncated`), so the
     gate can refuse to call a partial read a pass. */
  if (depth > 12 || out.length >= max) { out.truncated = true; return out; }
  let entries;
  try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch (e) { return out; }
  for (const e of entries) {
    if (out.length >= max) { out.truncated = true; break; }
    const full = path.join(dir, e.name);
    if (e.isDirectory()) {
      if (SKIP_DIRS.has(e.name) || e.name.startsWith(".")) continue;
      findSolidity(full, { root, exclude, max, out, depth: depth + 1 });
    } else if (e.isFile() && e.name.endsWith(".sol")) {
      const rel = path.relative(root, full).split(path.sep).join("/");
      if (SKIP_PATTERNS.some((re) => re.test("/" + rel))) continue;
      if (excluded(rel, exclude)) continue;
      out.push(full);
    }
  }
  return out;
}

/**
 * Run the analyzer over one source string.
 *
 * Three steps, in this order:
 *   1. the downloaded engine;
 *   2. the local detectors (lib/local.mjs), for the classes the engine misses
 *      on their plainest example — added only where the engine did not already
 *      report the same id in the same function;
 *   3. the precision pass (lib/precision.mjs), which removes or downgrades
 *      what the source itself disproves, and lists every one it touched.
 *
 * `raw: true` skips 2 and 3: the engine's answer, byte for byte.
 */
export function analyzeSource(engine, source, label = "source.sol", { raw = false, db = null, project = null } = {}) {
  const counts = zeroCounts();
  let findings = [];
  let r;
  /* {raw: true}: an engine that carries the precision pack itself (2026.12.22
     onwards) would otherwise apply it before this file does, without the
     project index; an older engine ignores the argument. */
  try { r = engine.analyze(source, { raw: true }); }
  catch (e) { return { counts, findings, score: null, skipped: String((e && e.message) || e), failed: true, file: label }; }

  // A file with no contract in it — an interface stub, a comment header — is
  // not a failure. It is nothing to review, and saying so beats a fake zero.
  if (!r || r.error) return { counts, findings, score: null, skipped: (r && r.error) || "no result", file: label };

  for (const f of r.findings || []) {
    const sev = SEVERITIES.includes(f.sev) ? f.sev : "info";
    findings.push({
      id: f.id, sev, title: f.title, file: label, line: lineFor(source, f),
      detail: f.detail || "", description: f.description || "",
      swc: f.swc || null, cwe: f.cwe || null, fn: f.fn || null,
    });
  }

  let precision = null;
  if (!raw) {
    /* One root cause, one finding: the engine reports an unchecked call under
       several ids depending on the call's shape. */
    const SAME = { "SAFE-0026": ["SAFE-0026", "SAFE-0131", "SAFE-0310"], "SAFE-0017": ["SAFE-0017"], "SAFE-0068": ["SAFE-0068", "SAFE-0249"] };
    const have = new Set(findings.map((f) => `${f.id}|${f.fn || ""}`));
    for (const l of localFindings(source, { db, label })) {
      const twins = SAME[l.id] || [l.id];
      if (twins.some((id) => have.has(`${id}|${l.fn || ""}`) || have.has(`${id}|`))) continue;
      findings.push(l);
    }
    const out = refine(findings, source, project);
    findings = out.kept;
    precision = { dropped: out.dropped, downgraded: out.downgraded };
    const loc = attachLocations(findings, source, { db, label, project });
    findings = loc.findings;
    precision.dropped.push(...loc.dropped);
    precision.downgraded.push(...loc.downgraded);
  }

  const lines = source.split("\n");
  for (const f of findings) {
    counts[f.sev]++;
    /* How much a finding points at. Not a probability — the engine publishes
       none, and inventing one would be the worst number this tool could print. */
    f.confidence = f.fn || (f.line && f.line > 1) ? "located" : "file-level";
    if (f.line > 1 && lines[f.line - 1] !== undefined) f.snippet = lines[f.line - 1].trim().slice(0, 200);
  }
  return {
    counts, findings, file: label,
    contract: r.contractName || null,
    loc: r.sloc || r.loc || 0,
    score: typeof r.score === "number" ? r.score : null,
    ...(precision ? { precision } : {}),
  };
}

/**
 * Point each class finding at every instance, and add a finding per function
 * where no finding describes a located class yet (lib/locate.mjs).
 *
 * An instance goes to the finding of its class in the same function, else to
 * a file-level finding of its class. Otherwise it becomes a new finding for
 * its function, which then goes through the precision pass like any other, so
 * a guard next to the shape still counts as the evidence it is.
 */
export function attachLocations(findings, source, { db = null, label = "source.sol", project = null } = {}) {
  let found;
  try { found = locate(parse(source)); } catch (e) { return { findings, dropped: [], downgraded: [] }; }
  if (!found.length) return { findings, dropped: [], downgraded: [] };
  const fresh = new Map();
  for (const x of found) {
    const c = CLASSES[x.cls];
    if (!c) continue;
    const mine = findings.filter((f) => c.ids.includes(f.id));
    /* A class whose new findings are weaker than the database's (overflow)
       lends its instances to whichever finding of the class there is. */
    const target = mine.find((f) => f.fn && f.fn === x.fn) || mine.find((f) => !f.fn) || (c.sev ? mine[0] : null);
    if (target) { (target.locations ||= []).push({ line: x.line, fn: x.fn, note: x.note }); continue; }
    if (!c.create) continue;
    const key = `${c.create}|${x.fn}`;
    if (!fresh.has(key)) {
      const meta = (db && db[c.create]) || LOCATE_META[c.create] || ENGINE_FALLBACK[c.create];
      if (!meta) continue;
      fresh.set(key, {
        id: c.create, sev: c.sev || meta.s, title: meta.t, file: label, line: x.line,
        detail: x.note, description: meta.d || "", swc: meta.w || null, cwe: meta.cwe || null,
        fn: x.fn, source: "saferico-cli", locations: [],
      });
    }
    fresh.get(key).locations.push({ line: x.line, fn: x.fn, note: x.note });
  }
  let dropped = [], downgraded = [];
  if (fresh.size) {
    const out = refine([...fresh.values()], source, project);
    findings = [...findings, ...out.kept];
    dropped = out.dropped;
    downgraded = out.downgraded;
  }
  for (const f of findings) {
    if (!f.locations) continue;
    const byLine = new Map();
    for (const l of f.locations) if (!byLine.has(l.line)) byLine.set(l.line, l);
    f.locations = [...byLine.values()].sort((a, b) => a.line - b.line);
    /* A file-level finding pointed at line 1. Its first instance is a better
       place to send a reviewer, and every other one is listed. */
    if (!f.fn && (!f.line || f.line <= 1)) f.line = f.locations[0].line;
  }
  return { findings, dropped, downgraded };
}

/** Run the analyzer over a set of files and merge the results. */
export function analyzeFiles(engine, files, { root = process.cwd(), raw = false, db = null, context = [] } = {}) {
  const counts = zeroCounts();
  const all = [];
  const perFile = [];
  const scores = [];
  const dropped = [];
  const downgraded = [];

  /* Read everything first: the precision pass follows `contract A is B` into
     B's file when B is part of the same scan, so a modifier inherited from a
     parent counts as the evidence it is. */
  const sources = {};
  for (const file of files) {
    const rel = path.relative(root, file).split(path.sep).join("/");
    try { sources[rel] = fs.readFileSync(file, "utf8"); } catch (e) { /* unreadable: skipped below */ }
  }
  /* `context` is read for inheritance only and never reported: a diff scan
     reports the changed files but still knows the parents they inherit. */
  const ctxSources = { ...sources };
  for (const file of context) {
    const rel = path.relative(root, file).split(path.sep).join("/");
    if (ctxSources[rel] !== undefined) continue;
    try { ctxSources[rel] = fs.readFileSync(file, "utf8"); } catch (e) { /* not needed */ }
  }
  const project = raw ? null : projectIndex(ctxSources);

  for (const [rel, source] of Object.entries(sources)) {
    if (!source.trim()) continue;

    const one = analyzeSource(engine, source, rel, { raw, db, project });
    if (one.skipped) { perFile.push({ file: rel, skipped: one.skipped, ...(one.failed ? { failed: true } : {}) }); continue; }

    for (const sev of SEVERITIES) counts[sev] += one.counts[sev];
    all.push(...one.findings);
    if (one.precision) { dropped.push(...one.precision.dropped); downgraded.push(...one.precision.downgraded); }
    if (one.score !== null) scores.push(one.score);
    perFile.push({ file: rel, contract: one.contract, loc: one.loc, counts: one.counts });
  }

  const rank = (s) => SEVERITIES.indexOf(s);
  all.sort((a, b) => rank(a.sev) - rank(b.sev) || a.file.localeCompare(b.file) || a.line - b.line);

  return {
    counts,
    findings: all,
    perFile,
    score: scores.length ? Math.round(scores.reduce((a, b) => a + b, 0) / scores.length) : null,
    /* Only what was actually READ. perFile also carries the files that were
       skipped (an interface stub with no contract body, a parse failure), and
       counting those made "3 file(s) analysed" true of a run that analysed
       none — while bin/saferico.mjs used the same number to decide whether to
       print "No Solidity files found", so it stayed silent too. */
    files: perFile.filter((f) => !f.skipped).length,
    skipped: perFile.filter((f) => f.skipped).length,
    precision: raw
      ? { applied: false, note: "raw mode: the engine's findings exactly as it reported them" }
      : { applied: true, dropped, downgraded },
  };
}

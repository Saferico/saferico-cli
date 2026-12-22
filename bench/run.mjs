#!/usr/bin/env node
/**
 * bench/run.mjs — how many real bugs does the scan catch, and how often does
 * it cry wolf on code that has already survived professional audits?
 *
 *   node bench/run.mjs                    the scan as users get it
 *   node bench/run.mjs --raw              the engine alone, no precision pass,
 *                                         no local detectors (the "before")
 *   node bench/run.mjs --json out.json    per-file detail
 *   node bench/run.mjs --md out.md        the summary as markdown
 *   node bench/run.mjs --min-recall 0.9 --max-critical-files 0.15 --min-smartbugs 0.95
 *                                         exit 1 when a number moves the wrong way
 *
 * Three sets:
 *   fixtures   bench/fixtures — small modern contracts, one known bug each,
 *              and clean ones. Labels are in each file's @bench-expect line.
 *   smartbugs  SmartBugs curated, 143 files labelled by researchers.
 *   audited    OpenZeppelin, Safe, Uniswap v2 + v3 core, solmate — code with
 *              professional audits and years on mainnet. Every high or critical
 *              finding on it is counted as a LIKELY false alarm. Not certain:
 *              audited code can still have bugs. But a scanner that fires
 *              criticals on most of it is not telling a reviewer anything.
 *
 * The engine comes from SAFERICO_ORIGIN (default saferico.com), or from a
 * directory holding sfi-engine.js + scan-safedb.js with --engine-dir.
 * Public corpora are fetched with git into bench/.cache, pinned by commit.
 */
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { loadEngine } from "../lib/engine.mjs";
import { analyzeSource, findSolidity } from "../lib/scan.mjs";
import { projectIndex } from "../lib/precision.mjs";
import { CATEGORY_IDS, UNSCORED } from "./labels.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const CACHE = path.join(ROOT, "bench", ".cache");
const FIXTURES = path.join(ROOT, "bench", "fixtures");
const CORPORA = JSON.parse(fs.readFileSync(path.join(ROOT, "bench", "corpora.json"), "utf8")).corpora;

const args = process.argv.slice(2);
const opt = (n, d = null) => { const i = args.indexOf(n); return i >= 0 && i + 1 < args.length ? args[i + 1] : d; };
const RAW = args.includes("--raw");
const JSON_OUT = opt("--json");
const MD_OUT = opt("--md");
const MIN_RECALL = opt("--min-recall") !== null ? Number(opt("--min-recall")) : null;
const MAX_CRIT_FILES = opt("--max-critical-files") !== null ? Number(opt("--max-critical-files")) : null;
const MAX_FIXTURE_FP = opt("--max-clean-alarms") !== null ? Number(opt("--max-clean-alarms")) : null;
const MIN_SB = opt("--min-smartbugs") !== null ? Number(opt("--min-smartbugs")) : null;
const ENGINE_DIR = opt("--engine-dir");
const ONLY = opt("--only");

const RANK = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
const atLeast = (s, m) => (RANK[s] ?? 0) >= RANK[m];

async function engine() {
  if (!ENGINE_DIR) return loadEngine({ origin: process.env.SAFERICO_ORIGIN || "https://saferico.com" });
  const sb = { console: { log() {}, warn() {}, error() {} } };
  sb.window = sb; sb.globalThis = sb; sb.self = sb;
  const ctx = vm.createContext(sb);
  for (const f of ["scan-safedb.js", "sfi-engine.js"]) vm.runInContext(fs.readFileSync(path.join(ENGINE_DIR, f), "utf8"), ctx);
  return { engine: sb.SaferICOEngine, version: "dir:" + path.basename(ENGINE_DIR), detectors: sb.SAFE_DETECTORS?.count, db: sb.SAFE_DB };
}

function fetchPinned(name) {
  const c = CORPORA[name];
  const dir = path.join(CACHE, name);
  const stamp = path.join(dir, ".bench-commit");
  if (fs.existsSync(stamp) && fs.readFileSync(stamp, "utf8").trim() === c.commit) return dir;
  fs.rmSync(dir, { recursive: true, force: true });
  fs.mkdirSync(dir, { recursive: true });
  const git = (...a) => execFileSync("git", ["-C", dir, ...a], { stdio: ["ignore", "ignore", "inherit"] });
  process.stderr.write(`fetching ${name} @ ${c.commit.slice(0, 10)} …\n`);
  git("init", "-q");
  git("remote", "add", "origin", c.repo);
  git("-c", "protocol.version=2", "fetch", "-q", "--depth", "1", "origin", c.commit);
  git("-c", "advice.detachedHead=false", "checkout", "-q", "FETCH_HEAD");
  fs.writeFileSync(stamp, c.commit + "\n");
  return dir;
}

function scanFile(loaded, file, label, project = null) {
  const src = fs.readFileSync(file, "utf8");
  return analyzeSource(loaded.engine, src, label, { raw: RAW, db: loaded.db, project });
}

function caught(findings, classes) {
  // "a|b" in a label: either class is a correct description of the bug.
  return classes.split("|").some((c) => {
    const ids = new Set(CATEGORY_IDS[c] || []);
    return findings.some((f) => ids.has(f.id) && atLeast(f.sev, "medium"));
  });
}

function runFixtures(loaded) {
  const rows = [];
  for (const kind of ["vulnerable", "clean"]) {
    const dir = path.join(FIXTURES, kind);
    for (const name of fs.readdirSync(dir).filter((f) => f.endsWith(".sol")).sort()) {
      const file = path.join(dir, name);
      const project = RAW ? null : projectIndex({ [name]: fs.readFileSync(file, "utf8") });
      const m = /@bench-expect:\s*([^\n]+)/.exec(fs.readFileSync(file, "utf8"));
      if (!m) continue;
      const expect = m[1].trim() === "none" ? [] : m[1].trim().split(/\s*,\s*/);
      const r = scanFile(loaded, file, `${kind}/${name}`, project);
      const expectedIds = new Set(expect.flatMap((c) => c.split("|")).flatMap((c) => CATEGORY_IDS[c] || []));
      const loud = r.findings.filter((f) => atLeast(f.sev, "high") && !expectedIds.has(f.id));
      rows.push({
        file: `${kind}/${name}`, kind, expect,
        caught: expect.map((c) => ({ class: c, hit: caught(r.findings, c) })),
        alarms: loud.map((f) => `${f.id} ${f.sev}`),
        findings: r.findings.map((f) => `${f.id} ${f.sev} ${f.fn || "-"}:${f.line}${f.source === "saferico-cli" ? " (local)" : ""}`),
        dropped: (r.precision?.dropped || []).length,
      });
    }
  }
  return rows;
}

function runSmartBugs(loaded) {
  const dir = fetchPinned("smartbugs");
  const labels = JSON.parse(fs.readFileSync(path.join(dir, "vulnerabilities.json"), "utf8"));
  const byClass = {};
  const misses = [];
  for (const e of labels) {
    const r = scanFile(loaded, path.join(dir, e.path), e.path);
    for (const c of new Set(e.vulnerabilities.map((v) => v.category))) {
      if (UNSCORED.has(c)) continue;
      const b = (byClass[c] ||= { total: 0, caught: 0 });
      b.total++;
      if (caught(r.findings, c)) b.caught++;
      else misses.push(`${e.path.replace(/^dataset\//, "")} (${c})`);
    }
  }
  return { byClass, misses };
}

function runAudited(loaded) {
  const out = {};
  for (const [name, c] of Object.entries(CORPORA)) {
    if (c.kind !== "audited") continue;
    const root = path.join(fetchPinned(name), c.dir);
    const files = findSolidity(root, { root, exclude: c.exclude || [], max: 2000 });
    /* The whole corpus is the project, as it is when a user scans their repo:
       a parent contract's modifier is evidence in the child's file. Parents
       outside the scanned directory (an excluded interfaces/ folder) are read
       too, because a real project's scan would include them. */
    const all = findSolidity(path.join(fetchPinned(name)), { root, max: 5000 });
    const project = RAW ? null : projectIndex(Object.fromEntries(all.map((f) => [f, fs.readFileSync(f, "utf8")])));
    const row = { files: 0, skipped: 0, critFiles: 0, loudFiles: 0, critical: 0, high: 0, dropped: 0, byId: {} };
    for (const f of files) {
      const rel = path.relative(root, f).split(path.sep).join("/");
      const r = scanFile(loaded, f, rel, project);
      if (r.skipped) { row.skipped++; continue; }
      row.files++;
      row.dropped += (r.precision?.dropped || []).length;
      const crit = r.findings.filter((x) => x.sev === "critical");
      const loud = r.findings.filter((x) => atLeast(x.sev, "high"));
      row.critical += crit.length;
      row.high += loud.length - crit.length;
      if (crit.length) row.critFiles++;
      if (loud.length) row.loudFiles++;
      for (const x of loud) {
        const k = `${x.id} ${x.sev}`;
        (row.byId[k] ||= { title: x.title, n: 0, where: [] }).n++;
        if (row.byId[k].where.length < 6) row.byId[k].where.push(`${rel}:${x.fn || "-"}:${x.line}`);
      }
    }
    out[name] = row;
  }
  return out;
}

const loaded = await engine();
const started = Date.now();
const res = { engine: loaded.version, detectors: loaded.detectors, mode: RAW ? "raw" : "refined", at: new Date().toISOString() };
if (!ONLY || ONLY === "fixtures") res.fixtures = runFixtures(loaded);
if (!ONLY || ONLY === "smartbugs") res.smartbugs = runSmartBugs(loaded);
if (!ONLY || ONLY === "audited") res.audited = runAudited(loaded);
res.ms = Date.now() - started;

/* ── summary ── */
const pct = (a, b) => (b ? `${Math.round((100 * a) / b)}%` : "–");
const L = [];
L.push(`# Bench — ${res.mode === "raw" ? "engine alone" : "engine + saferico-cli precision pass + local detectors"}`);
L.push("");
L.push(`Engine ${res.engine}, ${res.detectors} detectors. Run ${res.at}.`);
let recall = null, cleanAlarms = null, critShare = null;
if (res.fixtures) {
  const v = res.fixtures.filter((r) => r.kind === "vulnerable");
  const hit = v.filter((r) => r.caught.every((c) => c.hit)).length;
  const clean = res.fixtures.filter((r) => r.kind === "clean");
  cleanAlarms = clean.reduce((a, r) => a + r.alarms.length, 0);
  recall = hit / v.length;
  L.push("", "## Fixtures", "", `- Known bugs caught (medium+): **${hit} of ${v.length}**`,
    `- High/critical alarms on the ${clean.length} clean files: **${cleanAlarms}**`, "",
    "| File | Expected | Caught | High/critical outside the expected class |", "| --- | --- | --- | --- |");
  for (const r of res.fixtures) {
    L.push(`| ${r.file} | ${r.expect.join(", ") || "none"} | ${r.kind === "clean" ? "–" : r.caught.every((c) => c.hit) ? "yes" : "**no**"} | ${r.alarms.join("; ") || "0"} |`);
  }
}
if (res.smartbugs) {
  const b = res.smartbugs.byClass;
  const tot = Object.values(b).reduce((a, x) => a + x.total, 0);
  const hit = Object.values(b).reduce((a, x) => a + x.caught, 0);
  L.push("", "## SmartBugs curated (labelled)", "", `Caught at medium or above: **${hit} of ${tot}** (${pct(hit, tot)}).`, "",
    "| Class | Labelled | Caught |", "| --- | --- | --- |");
  for (const [c, x] of Object.entries(b).sort()) L.push(`| ${c} | ${x.total} | ${x.caught} (${pct(x.caught, x.total)}) |`);
  res.smartbugs.recall = hit / tot;
}
if (res.audited) {
  L.push("", "## Audited code (every high/critical counted as a likely false alarm)", "",
    "| Corpus | Files | Files with a critical | Files with high+ | Criticals | Highs |", "| --- | --- | --- | --- | --- | --- |");
  let F = 0, CF = 0;
  for (const [n, r] of Object.entries(res.audited)) {
    F += r.files; CF += r.critFiles;
    L.push(`| ${n} | ${r.files} | ${r.critFiles} (${pct(r.critFiles, r.files)}) | ${r.loudFiles} (${pct(r.loudFiles, r.files)}) | ${r.critical} | ${r.high} |`);
  }
  critShare = CF / F;
  L.push("", `All audited: ${CF} of ${F} files carry a critical (${pct(CF, F)}).`);
}
const md = L.join("\n") + "\n";
process.stdout.write(md);
if (MD_OUT) fs.writeFileSync(MD_OUT, md);
if (JSON_OUT) fs.writeFileSync(JSON_OUT, JSON.stringify(res, null, 2) + "\n");

let bad = false;
if (MIN_RECALL !== null && recall !== null && recall < MIN_RECALL) { console.error(`recall ${recall} below ${MIN_RECALL}`); bad = true; }
if (MAX_CRIT_FILES !== null && critShare !== null && critShare > MAX_CRIT_FILES) { console.error(`critical-file share ${critShare} above ${MAX_CRIT_FILES}`); bad = true; }
if (MIN_SB !== null && res.smartbugs && res.smartbugs.recall < MIN_SB) { console.error(`SmartBugs recall ${res.smartbugs.recall} below ${MIN_SB}`); bad = true; }
if (MAX_FIXTURE_FP !== null && cleanAlarms !== null && cleanAlarms > MAX_FIXTURE_FP) { console.error(`clean alarms ${cleanAlarms} above ${MAX_FIXTURE_FP}`); bad = true; }
process.exitCode = bad ? 1 : 0;

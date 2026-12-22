#!/usr/bin/env node
/**
 * bench/compare.mjs — SaferICO next to Slither, on the same labelled files.
 *
 * Runs on CI, where Slither and solc can be installed (pipx + the solc the
 * pragma asks for). Every tool sees the same bench/fixtures files and is
 * scored the same way:
 *
 *   caught  the file's labelled bug class appears at medium or above
 *   alarms  high or critical findings on the clean files (a `--fail-on high`
 *           gate would fail on each of them)
 *
 * Slither's checks are mapped to bug classes through the same table the CLI
 * uses to pair findings (SLITHER_CLASSES in lib/slither.mjs), so a Slither
 * check counts for a class exactly when it describes that class.
 *
 *   node bench/compare.mjs [--md out.md]
 */
import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import { fileURLToPath } from "node:url";
import { loadEngine } from "../lib/engine.mjs";
import { analyzeSource } from "../lib/scan.mjs";
import { projectIndex } from "../lib/precision.mjs";
import { slitherRun, SLITHER_CLASSES } from "../lib/slither.mjs";
import { CATEGORY_IDS } from "./labels.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const FIX = path.join(ROOT, "bench", "fixtures");
const args = process.argv.slice(2);
const MD = args.includes("--md") ? args[args.indexOf("--md") + 1] : null;
const RANK = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };

const cases = [];
for (const kind of ["vulnerable", "clean"]) {
  for (const name of fs.readdirSync(path.join(FIX, kind)).filter((f) => f.endsWith(".sol")).sort()) {
    const file = path.join(FIX, kind, name);
    const src = fs.readFileSync(file, "utf8");
    const m = /@bench-expect:\s*([^\n]+)/.exec(src);
    if (!m) continue;
    cases.push({ kind, name, file, src, expect: m[1].trim() === "none" ? [] : m[1].trim().split(/\s*,\s*/) });
  }
}

const hitClass = (ids, cls) => cls.split("|").some((c) => (CATEGORY_IDS[c] || []).some((id) => ids.has(id)));

function score(label, perFile) {
  let caught = 0, vuln = 0, alarms = 0;
  const misses = [];
  for (const c of cases) {
    const fs_ = perFile(c);
    if (c.kind === "vulnerable") {
      vuln++;
      const ids = new Set(fs_.filter((f) => RANK[f.sev] >= RANK.medium).flatMap((f) => f.ids));
      if (c.expect.every((cls) => hitClass(ids, cls))) caught++; else misses.push(c.name);
    } else {
      alarms += fs_.filter((f) => RANK[f.sev] >= RANK.high).length;
    }
  }
  return { label, caught, vuln, alarms, misses };
}

const loaded = await loadEngine({ origin: process.env.SAFERICO_ORIGIN || "https://saferico.com" });
const rows = [];
for (const raw of [false, true]) {
  rows.push(score(raw ? "SaferICO engine alone (--raw)" : "SaferICO (engine + precision pass + local detectors)", (c) =>
    analyzeSource(loaded.engine, c.src, c.name, { raw, db: loaded.db, project: raw ? null : projectIndex({ [c.name]: c.src }) })
      .findings.map((f) => ({ sev: f.sev, ids: [f.id] }))));
}

/* Slither, one file at a time, so a compile error in one fixture cannot hide
   the result of another. */
const slither = new Map();
let version = null, ran = 0;
for (const c of cases) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "cmp-"));
  const f = path.join(dir, c.name);
  fs.writeFileSync(f, c.src);
  const r = await slitherRun({ root: dir, files: [f], workspace: dir, install: true, log: () => {}, solcCache: path.join(os.tmpdir(), "saferico-solc") });
  if (r.ran) { ran++; version = r.version; }
  slither.set(c.name, r.ran ? r.findings.map((x) => ({ sev: x.sev, ids: SLITHER_CLASSES[x.check] || [], check: x.check })) : null);
  if (!r.ran) process.stderr.write(`slither did not run on ${c.name}: ${r.error}\n`);
}
if (ran) rows.push(score(`Slither ${version}`, (c) => slither.get(c.name) || []));

const L = ["# SaferICO vs Slither on the labelled fixtures", "",
  `${cases.filter((c) => c.kind === "vulnerable").length} files with one known bug each, ${cases.filter((c) => c.kind === "clean").length} clean files. Run ${new Date().toISOString()}.`, "",
  "| Tool | Known bugs caught (medium+) | High/critical alarms on clean files | Missed |", "| --- | --- | --- | --- |"];
for (const r of rows) L.push(`| ${r.label} | ${r.caught} of ${r.vuln} | ${r.alarms} | ${r.misses.join(", ") || "none"} |`);
if (ran < cases.length) L.push("", `Slither compiled ${ran} of ${cases.length} files; files it could not compile count as finding nothing.`);
L.push("", "Slither checks count for a class through lib/slither.mjs SLITHER_CLASSES. Slither has no detector for missing access control on a mint, signature replay or spot-price oracles, which is where most of its misses come from; it is the stronger tool on data-flow bugs it does model.");
const md = L.join("\n") + "\n";
process.stdout.write(md);
if (MD) fs.writeFileSync(MD, md);

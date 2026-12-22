#!/usr/bin/env node
/**
 * bench/solidifi.mjs — per-bug recall on the SolidiFI benchmark.
 *
 * SolidiFI (Ghaleb & Pattabiraman, ISSTA 2020) injected 9,369 bugs of seven
 * types into 350 real contracts and logged where each one is (BugLog_N.csv:
 * first line and length). It is the benchmark the static-analysis papers use
 * to compare Slither, Mythril, Securify, SmartCheck, Oyente and Manticore.
 *
 * A bug counts as found when a finding of its class points INTO its lines:
 * the finding's own line, or any of its `locations`. Per line, not per file —
 * a scanner that says "reentrancy somewhere in this contract" finds one of
 * the 27 reentrancy bugs in it, not all 27.
 *
 *   node bench/solidifi.mjs [--raw] [--engine-dir d] [--json f] [--md f]
 *        [--with-slither]    also run Slither on every contract (CI: installs it)
 *        [--min-recall x]    exit 1 when overall recall (medium+) is below x
 */
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import os from "node:os";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { loadEngine } from "../lib/engine.mjs";
import { analyzeSource } from "../lib/scan.mjs";
import { CATEGORY_IDS } from "./labels.mjs";
import { slitherRun } from "../lib/slither.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const CACHE = path.join(ROOT, "bench", ".cache");
const C = JSON.parse(fs.readFileSync(path.join(ROOT, "bench", "corpora.json"), "utf8")).corpora.solidifi;

const args = process.argv.slice(2);
const opt = (n, d = null) => { const i = args.indexOf(n); return i >= 0 && i + 1 < args.length ? args[i + 1] : d; };
const RAW = args.includes("--raw");
const ENGINE_DIR = opt("--engine-dir");
const WITH_SLITHER = args.includes("--with-slither");
const MIN = opt("--min-recall") !== null ? Number(opt("--min-recall")) : null;

/* SolidiFI's seven types, as the bench's classes. "Unchecked-Send" in SolidiFI
   is an UNPROTECTED ether send (anyone can make the contract pay), so it maps
   to access control; "Unhandled-Exceptions" is the unchecked return value. */
export const TYPES = {
  "Re-entrancy": { classes: ["reentrancy"] },
  "Unhandled-Exceptions": { classes: ["unchecked_low_level_calls"] },
  /* Strict: only the finding that says exactly this, so a broad access-
     control finding elsewhere in the function is not counted as a hit. */
  "Unchecked-Send": { ids: ["SAFE-0006"] },
  "Timestamp-Dependency": { classes: ["time_manipulation"] },
  "TOD": { classes: ["front_running"] },
  "Overflow-Underflow": { classes: ["arithmetic"] },
  "tx.origin": { ids: ["SAFE-0007"] },
};
const idsFor = (type) => new Set([...(TYPES[type].ids || []), ...(TYPES[type].classes || []).flatMap((k) => CATEGORY_IDS[k] || [])]);
/* Slither detector names per type, for --with-slither. Slither has no
   overflow detector for pre-0.8 code; `tautology` catches the injected
   `require(balance - value >= 0)`. It has no ordering detector either;
   `arbitrary-send-eth` fires on a payout to an address anyone can set. */
export const SLITHER_TYPES = {
  "Re-entrancy": /^reentrancy-/,
  "Unhandled-Exceptions": /^(unchecked-send|unchecked-lowlevel|unchecked-transfer|unused-return)$/,
  "Unchecked-Send": /^arbitrary-send-eth$/,
  "Timestamp-Dependency": /^timestamp$/,
  "TOD": /^arbitrary-send-eth$/,
  "Overflow-Underflow": /^tautology$/,
  "tx.origin": /^tx-origin$/,
};
const RANK = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };

function fetchPinned() {
  const dir = path.join(CACHE, "solidifi");
  const stamp = path.join(dir, ".bench-commit");
  if (fs.existsSync(stamp) && fs.readFileSync(stamp, "utf8").trim() === C.commit) return dir;
  fs.rmSync(dir, { recursive: true, force: true });
  fs.mkdirSync(dir, { recursive: true });
  const git = (...a) => execFileSync("git", ["-C", dir, ...a], { stdio: ["ignore", "ignore", "inherit"] });
  process.stderr.write(`fetching solidifi @ ${C.commit.slice(0, 10)} …\n`);
  git("init", "-q");
  git("remote", "add", "origin", C.repo);
  git("-c", "protocol.version=2", "fetch", "-q", "--depth", "1", "origin", C.commit);
  git("-c", "advice.detachedHead=false", "checkout", "-q", "FETCH_HEAD");
  fs.writeFileSync(stamp, C.commit + "\n");
  return dir;
}

/** Every contract with its bugs: [{type, file, bugs: [{from, to}]}]. */
export function contracts(dir) {
  const out = [];
  for (const type of Object.keys(TYPES)) {
    const d = path.join(dir, C.dir, type);
    for (let i = 1; i <= 50; i++) {
      const file = path.join(d, `buggy_${i}.sol`), log = path.join(d, `BugLog_${i}.csv`);
      if (!fs.existsSync(file) || !fs.existsSync(log)) continue;
      const bugs = fs.readFileSync(log, "utf8").split(/\r?\n/).slice(1).filter(Boolean).map((l) => {
        const [loc, len] = l.split(",").map(Number);
        return { from: loc, to: loc + Math.max(1, len) - 1 };
      }).filter((b) => b.from > 0);
      out.push({ type, file, rel: `${type}/buggy_${i}.sol`, bugs });
    }
  }
  return out;
}

async function engine() {
  if (!ENGINE_DIR) return loadEngine({ origin: process.env.SAFERICO_ORIGIN || "https://saferico.com" });
  const sb = { console: { log() {}, warn() {}, error() {} } };
  sb.window = sb; sb.globalThis = sb; sb.self = sb;
  const ctx = vm.createContext(sb);
  for (const f of ["scan-safedb.js", "sfi-engine.js"]) vm.runInContext(fs.readFileSync(path.join(ENGINE_DIR, f), "utf8"), ctx);
  return { engine: sb.SaferICOEngine, version: "dir:" + path.basename(ENGINE_DIR), detectors: sb.SAFE_DETECTORS?.count, db: sb.SAFE_DB };
}

/** Lines a finding points at: its own and every listed location. */
const linesOf = (f) => [f.line, ...((f.locations || []).map((l) => l.line))].filter((n) => n > 0);

function score(list, pointsFor) {
  const by = {};
  for (const k of Object.keys(TYPES)) by[k] = { bugs: 0, any: 0, med: 0, files: 0, outside: 0 };
  for (const c of list) {
    const b = by[c.type];
    b.files++;
    const { any, med } = pointsFor(c);
    for (const bug of c.bugs) {
      b.bugs++;
      const inside = (n) => n >= bug.from && n <= bug.to;
      if (any.some(inside)) b.any++;
      if (med.some(inside)) b.med++;
    }
    const inAny = (n) => c.bugs.some((bug) => n >= bug.from && n <= bug.to);
    b.outside += [...new Set(any)].filter((n) => !inAny(n)).length;
  }
  return by;
}

const dir = fetchPinned();
const list = contracts(dir);
const loaded = await engine();
const started = Date.now();
const oursPts = new Map();
const ours = score(list, (c) => {
  const r = analyzeSource(loaded.engine, fs.readFileSync(c.file, "utf8"), c.rel, { raw: RAW, db: loaded.db });
  const ids = idsFor(c.type);
  const hits = r.findings.filter((f) => ids.has(f.id));
  const pts = {
    any: hits.flatMap(linesOf),
    med: hits.filter((f) => RANK[f.sev] >= RANK.medium).flatMap(linesOf),
  };
  oursPts.set(c.rel, pts);
  return pts;
});

/* Slither, one contract at a time, each with the solc its pragma asks for.
   A finding counts for a bug when the lines of its primary element overlap
   the bug's: generous to Slither, whose elements are whole functions, while
   SaferICO is scored on the single lines it points at. */
let slither = null, slitherVersion = null;
const errs = new Map();
if (WITH_SLITHER) {
  const got = new Map();
  let ran = 0;
  for (const c of list) {
    const r = await slitherRun({ root: path.dirname(c.file), files: [c.file], workspace: path.dirname(c.file), install: true,
      log: () => {}, solcCache: path.join(os.tmpdir(), "saferico-solc"), timeoutMs: 120000 });
    if (r.ran) { ran++; slitherVersion = r.version; }
    else { const k = String(r.error || "did not run").split("\n")[0].slice(0, 160); errs.set(k, (errs.get(k) || 0) + 1); }
    got.set(c.rel, r.ran ? r.findings : null);
  }
  const slitherPts = (c) => {
    const fs_ = got.get(c.rel) || [];
    const rx = SLITHER_TYPES[c.type];
    const span = (f) => { const [a, b] = f.lines || [f.line, f.line]; const o = []; for (let n = a; n <= b && o.length < 400; n++) o.push(n); return o; };
    const mine = fs_.filter((f) => rx.test(f.check));
    return { any: mine.flatMap(span), med: mine.filter((f) => f.sev === "high" || f.sev === "medium" || f.sev === "critical").flatMap(span) };
  };
  slither = score(list, slitherPts);
  slither._ran = ran;
  /* The same totals on only the contracts Slither compiled, so a compile
     failure is not counted as a Slither miss. */
  const both = list.filter((c) => got.get(c.rel));
  slither._both = { n: both.length, s: score(both, slitherPts), o: score(both, (c) => oursPts.get(c.rel)) };
}

const pct = (a, b) => (b ? `${Math.round((100 * a) / b)}%` : "–");
const total = (by, k) => Object.values(by).reduce((n, b) => n + (b[k] || 0), 0);
const L = [];
L.push(`# SolidiFI — per-bug recall (${RAW ? "engine alone" : "engine + saferico-cli"})`, "");
L.push(`Engine ${loaded.version}. ${list.length} contracts, ${total(ours, "bugs")} injected bugs. A bug is found when a finding of its class points into its lines.`, "");
L.push(`| Bug type | Bugs | SaferICO (any severity) | SaferICO (medium+) |${slither ? " Slither (any severity) | Slither (medium+) |" : ""}`);
L.push(`| --- | --- | --- | --- |${slither ? " --- | --- |" : ""}`);
for (const [k, b] of Object.entries(ours)) {
  const s = slither && slither[k];
  L.push(`| ${k} | ${b.bugs} | ${b.any} (${pct(b.any, b.bugs)}) | ${b.med} (${pct(b.med, b.bugs)}) |${s ? ` ${s.any} (${pct(s.any, s.bugs)}) | ${s.med} (${pct(s.med, s.bugs)}) |` : ""}`);
}
const ta = total(ours, "any"), tm = total(ours, "med"), tb = total(ours, "bugs");
L.push(`| **All** | ${tb} | **${ta} (${pct(ta, tb)})** | **${tm} (${pct(tm, tb)})** |${slither ? ` ${total(slither, "any")} (${pct(total(slither, "any"), tb)}) | ${total(slither, "med")} (${pct(total(slither, "med"), tb)}) |` : ""}`);
if (slither && slither._both.n) {
  const b = slither._both, bt = total(b.o, "bugs");
  L.push("", `On the ${b.n} contracts Slither compiled (${bt} bugs): SaferICO ${pct(total(b.o, "any"), bt)} any severity, ${pct(total(b.o, "med"), bt)} medium+; Slither ${pct(total(b.s, "any"), bt)} any severity, ${pct(total(b.s, "med"), bt)} medium+.`);
}
if (slither && errs.size) L.push("", "Slither did not run on some contracts: " + [...errs.entries()].sort((a, b) => b[1] - a[1]).slice(0, 4).map(([k, n]) => `${n} × ${k.replace(/\.+$/, "")}`).join("; ") + ".");
if (slither) L.push("", `Slither ${slitherVersion || ""} ran on ${slither._ran} of ${list.length} contracts (a contract it could not compile scores zero for it). Its findings count when their function's lines overlap the bug's.`);
L.push("", `Lines a SaferICO finding of the bug's class points at outside every injected bug: ${total(ours, "outside")}. The host contracts are real Etherscan code, so some of these are real issues rather than false alarms.`);
L.push("", `Run ${((Date.now() - started) / 1000).toFixed(1)} s.`);
const md = L.join("\n") + "\n";
process.stdout.write(md);
if (opt("--md")) fs.writeFileSync(opt("--md"), md);
if (opt("--json")) fs.writeFileSync(opt("--json"), JSON.stringify({ ours, slither, engine: loaded.version, raw: RAW }, null, 2));
if (MIN !== null && tm / tb < MIN) { console.error(`recall ${pct(tm, tb)} is below ${MIN * 100}%`); process.exit(1); }

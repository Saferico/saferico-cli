/**
 * Findings a team has reviewed, handled on the record.
 *
 * Same formats as saferico-audit-mcp, on purpose: a comment written for one
 * tool is honoured by the other.
 *
 *   1. Inline, in the Solidity:
 *        // saferico-disable-next-line SAFE-0012 -- owner is a timelock
 *        function setFee(uint256 f) external { ... }
 *      `saferico-disable-line` as a trailing comment covers its own line, and
 *      `saferico-disable-file` anywhere covers the file. No id means every
 *      detector. Text after `--` is the reason, and it is printed.
 *      `saferico-disable-start` … `saferico-disable-end` covers the lines between.
 *
 *   2. `.saferico-ignore.json`, in the scanned directory or a parent up to the
 *      repository root:
 *        { "ignore": [ { "detector": "SAFE-0012", "file": "src/Fee.sol",
 *                        "function": "setFee", "reason": "owner is a timelock" } ] }
 *      An entry that matches everything, or gives no reason, is refused.
 *
 *   3. `.saferico-baseline.json` (`saferico scan --write-baseline`): what was
 *      there when the team started. Only NEW findings fail the gate.
 *
 * None of them deletes a finding. Suppressed findings leave the gate and are
 * listed under `suppressed` in the JSON, in SARIF (as suppressed results, so
 * GitHub shows them as dismissed with the reason) and at the end of the table.
 */
import fs from "node:fs";
import path from "node:path";
import { excluded } from "./scan.mjs";

export const IGNORE_FILE = ".saferico-ignore.json";
export const BASELINE_FILE = ".saferico-baseline.json";

const DIRECTIVE = /saferico-disable-(next-line|line|file|start|end)\b([^\n]*)/g;

function parseTail(tail) {
  const raw = String(tail || "").replace(/\*\/.*$/, "");
  const [idsPart, ...rest] = raw.split("--");
  const ids = idsPart.split(/[\s,]+/).map((s) => s.trim()).filter((s) => /^[A-Za-z][\w.-]*$/.test(s));
  return { ids, reason: rest.join("--").trim() || null };
}

/** Inline directives in one file. */
export function parseInline(source) {
  const out = [];
  const open = []; // saferico-disable-start … -end, as Slither has
  const lineCount = String(source == null ? "" : source).split("\n").length;
  const lines = String(source == null ? "" : source).split("\n");
  for (let i = 0; i < lines.length; i++) {
    const text = lines[i];
    if (!text.includes("saferico-disable-")) continue;
    // Only inside a comment: a string that mentions the word is not a directive.
    const starts = [text.indexOf("//"), text.indexOf("/*"), /^\s*\*/.test(text) ? text.search(/\*/) : -1].filter((n) => n >= 0);
    if (!starts.length) continue;
    const commentAt = Math.min(...starts);
    DIRECTIVE.lastIndex = 0;
    for (let m; (m = DIRECTIVE.exec(text));) {
      if (m.index < commentAt) continue;
      const { ids, reason } = parseTail(m[2]);
      if (m[1] === "start") { open.push({ ids, reason, at: i + 1 }); continue; }
      if (m[1] === "end") {
        // An end closes the latest start with the same ids (or the latest start at all).
        let k = open.length - 1;
        for (let q = open.length - 1; q >= 0; q--) if (open[q].ids.join(",") === ids.join(",")) { k = q; break; }
        if (k >= 0) { const s0 = open.splice(k, 1)[0]; out.push({ scope: "range", from: s0.at, to: i + 1, line: null, ids: s0.ids, reason: s0.reason, at: s0.at }); }
        continue;
      }
      if (m[1] === "file") out.push({ scope: "file", line: null, ids, reason, at: i + 1 });
      else if (m[1] === "line") out.push({ scope: "line", line: i + 1, ids, reason, at: i + 1 });
      else {
        // next-line skips blank and comment lines, so a stack of directives applies to one function.
        let j = i + 1;
        while (j < lines.length && (/^\s*$/.test(lines[j]) || /^\s*(\/\/|\/\*|\*)/.test(lines[j]))) j++;
        out.push({ scope: "line", line: j + 1, ids, reason, at: i + 1 });
      }
    }
  }
  // A start with no end runs to the end of the file, and says so in its reason.
  for (const s0 of open) out.push({ scope: "range", from: s0.at, to: lineCount, line: null, ids: s0.ids, reason: (s0.reason ? s0.reason + " " : "") + "(saferico-disable-start with no matching end)", at: s0.at });
  return out;
}

/** Walk up from `start` to the repository root looking for `name`. */
function nearest(start, name) {
  if (!start) return null;
  let dir = path.resolve(start);
  try { if (!fs.statSync(dir).isDirectory()) dir = path.dirname(dir); } catch (e) { return null; }
  for (let depth = 0; depth < 25; depth++) {
    const candidate = path.join(dir, name);
    if (fs.existsSync(candidate)) return candidate;
    if (fs.existsSync(path.join(dir, ".git"))) break;
    const up = path.dirname(dir);
    if (up === dir) break;
    dir = up;
  }
  return null;
}

/** The nearest ignore file, validated. */
export function loadIgnoreFile(start, explicit = null) {
  const warnings = [];
  const file = explicit ? path.resolve(explicit) : nearest(start, IGNORE_FILE);
  if (!file) return { path: null, rules: [], warnings };
  let parsed;
  try { parsed = JSON.parse(fs.readFileSync(file, "utf8")); }
  catch (e) { return { path: file, rules: [], warnings: [`${file} is not valid JSON and was ignored: ${(e && e.message) || e}`] }; }
  const list = Array.isArray(parsed) ? parsed : Array.isArray(parsed && parsed.ignore) ? parsed.ignore : [];
  const rules = [];
  list.forEach((r, i) => {
    if (!r || typeof r !== "object") { warnings.push(`${IGNORE_FILE} entry ${i + 1} is not an object; skipped.`); return; }
    const detector = typeof r.detector === "string" ? r.detector.trim() : "";
    const f = typeof r.file === "string" ? r.file.trim() : "";
    const fn = typeof r.function === "string" ? r.function.trim() : "";
    const reason = typeof r.reason === "string" ? r.reason.trim() : "";
    if (!detector && !f && !fn) { warnings.push(`${IGNORE_FILE} entry ${i + 1} names no detector, file or function, so it would hide everything and was refused.`); return; }
    if (!reason) { warnings.push(`${IGNORE_FILE} entry ${i + 1} has no reason, so it was refused. Say why the finding is not a bug.`); return; }
    rules.push({ detector: detector || null, file: f || null, function: fn || null, reason });
  });
  return { path: file, rules, warnings };
}

const keyOf = (detector, file, fn) => `${detector}|${file}|${fn || ""}`;
export const findingKey = (f) => keyOf(f.id, f.file, f.fn);

/** A baseline document for these findings. Matching survives line shifts. */
export function buildBaseline(findings, { engine = null, now = new Date() } = {}) {
  const rows = new Map();
  for (const f of findings || []) {
    const k = findingKey(f);
    const row = rows.get(k) || { detector: f.id, file: f.file, ...(f.fn ? { function: f.fn } : {}), severity: f.sev, count: 0 };
    row.count += 1;
    rows.set(k, row);
  }
  return {
    version: 1,
    created: now.toISOString().slice(0, 10),
    engine,
    note: "Findings present when this baseline was written. They are reported as pre-existing and do not fail the gate. Delete an entry once it is fixed.",
    entries: [...rows.values()].sort((a, b) => a.file.localeCompare(b.file) || a.detector.localeCompare(b.detector)),
  };
}

export function loadBaseline(start, explicit = null) {
  const file = explicit ? path.resolve(explicit) : nearest(start, BASELINE_FILE);
  if (!file) return { path: null, created: null, entries: [], warnings: [] };
  if (explicit && !fs.existsSync(file)) return { path: file, created: null, entries: [], warnings: [`baseline ${file} does not exist`] };
  try {
    const doc = JSON.parse(fs.readFileSync(file, "utf8"));
    const entries = (Array.isArray(doc && doc.entries) ? doc.entries : [])
      .filter((e) => e && typeof e.detector === "string" && typeof e.file === "string")
      .map((e) => ({ detector: e.detector, file: e.file, function: typeof e.function === "string" ? e.function : null, count: Number.isInteger(e.count) && e.count > 0 ? e.count : 1 }));
    return { path: file, created: typeof doc.created === "string" ? doc.created : null, entries, warnings: [] };
  } catch (e) {
    return { path: file, created: null, entries: [], warnings: [`${file} is not valid JSON and was ignored: ${(e && e.message) || e}`] };
  }
}

/** Glob or substring, the same rules --exclude uses; a bare file name matches at any depth. */
export function pathMatches(rel, pattern) {
  if (!pattern) return true;
  const r = String(rel || "").replace(/\\/g, "/");
  const p = String(pattern).replace(/\\/g, "/");
  if (!/[*?]/.test(p)) return r === p || r.endsWith("/" + p) || r.includes(p);
  return excluded(r, [p]) || excluded(r, ["**/" + p]);
}

/**
 * Split findings into active and suppressed.
 * @param {object[]} findings
 * @param {{sources?: Record<string,string>, rules?: object[], baseline?: object}} ctx
 */
export function applySuppressions(findings, { sources = {}, rules = [], baseline = null } = {}) {
  const budget = new Map();
  for (const e of (baseline && baseline.entries) || []) {
    const k = keyOf(e.detector, e.file, e.function);
    budget.set(k, (budget.get(k) || 0) + e.count);
  }
  const inline = new Map();
  const inlineFor = (file) => {
    if (!inline.has(file)) inline.set(file, sources[file] != null ? parseInline(sources[file]) : []);
    return inline.get(file);
  };
  const same = (a, b) => String(a).toLowerCase() === String(b).toLowerCase();

  const active = [], suppressed = [];
  for (const f of findings || []) {
    let hit = null;
    for (const d of inlineFor(f.file)) {
      if (d.ids.length && !d.ids.some((x) => same(x, f.id))) continue;
      if (d.scope === "file" || d.line === f.line || (d.scope === "range" && f.line >= d.from && f.line <= d.to)) {
        hit = { by: "inline", reason: d.reason || "inline saferico-disable comment (no reason given)", at: `${f.file}:${d.at}` };
        break;
      }
    }
    if (!hit) {
      for (const r of rules) {
        if (r.detector && !same(r.detector, f.id)) continue;
        if (r.file && !pathMatches(f.file, r.file)) continue;
        if (r.function && r.function !== (f.fn || "")) continue;
        hit = { by: "ignore-file", reason: r.reason };
        break;
      }
    }
    if (!hit && budget.size) {
      const k = findingKey(f);
      const left = budget.get(k) || 0;
      if (left > 0) {
        budget.set(k, left - 1);
        hit = { by: "baseline", reason: `pre-existing: in the baseline${baseline.created ? ` written ${baseline.created}` : ""}` };
      }
    }
    if (hit) suppressed.push({ ...f, suppressed: hit });
    else active.push(f);
  }
  return { active, suppressed };
}

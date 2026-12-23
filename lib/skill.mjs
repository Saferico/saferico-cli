/**
 * `saferico skill <path>` — Agent Config Scan, over a whole directory.
 *
 * ── WHAT THIS ADDS OVER THE WEB SCANNER ─────────────────────────────────────
 * The web page reads one file, up to 128 KB, and you have to paste it. This
 * walks a directory, applies the same rules to every file worth reading, and
 * — the part that matters — NEVER SENDS ANYTHING ANYWHERE. There is no API
 * key, no origin, no fetch. The rules are compiled into this package by
 * scripts/skillpkg.mjs from the same source the website runs, so the two
 * cannot disagree about a file.
 *
 * That is the whole reason this command exists: the files most worth scanning
 * are the ones somebody is about to install into a machine that holds their
 * credentials, and asking them to paste those into a website first is asking
 * the wrong thing.
 *
 * ── WHAT IT READS ───────────────────────────────────────────────────────────
 * Only the file types an agent actually treats as instructions or
 * configuration — see EXTENSIONS. It does not read .js, .py or .go: those are
 * programs, and a pattern scanner over a program produces noise, not findings.
 * A tool whose output nobody trusts is worse than no tool.
 */
import fs from "node:fs";
import path from "node:path";
import { scanSkill, MAX_INPUT, SEVERITIES } from "./skillscan.mjs";

/** Files an agent reads as instructions or configuration. Nothing else. */
const EXTENSIONS = new Set([".md", ".markdown", ".mdx", ".json", ".jsonc", ".json5", ".txt", ".yaml", ".yml", ".toml"]);

/** Names that are configuration regardless of extension. */
const NAMED = new Set([".mcp.json", ".safericorc.json", "claude_desktop_config.json"]);

/** Never walked. Vendored trees are somebody else's problem and a scan full of
 *  findings in node_modules is a scan nobody reads twice. */
const SKIP_DIRS = new Set([
  "node_modules", ".git", "dist", "build", "out", "coverage", "vendor",
  "target", "__pycache__", ".venv", "venv", ".next", ".cache",
]);

const MAX_DEPTH = 10;
export const DEFAULT_MAX_FILES = 200;

/**
 * Walk a directory (or accept a single file) and return the paths to scan.
 * Bounded on depth and count — a symlinked loop or a monorepo must not turn a
 * security check into a hang.
 */
export function collect(root, { maxFiles = DEFAULT_MAX_FILES } = {}) {
  const abs = path.resolve(root);
  let st;
  try { st = fs.statSync(abs); }
  catch (e) { return { error: `No such path: ${root}` }; }

  if (st.isFile()) return { files: [abs], truncated: false };

  const out = [];
  let truncated = false;

  const walk = (dir, depth) => {
    if (depth > MAX_DEPTH || out.length >= maxFiles) return;
    let entries;
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); }
    catch (e) { return; }
    for (const e of entries) {
      if (out.length >= maxFiles) { truncated = true; return; }
      const full = path.join(dir, e.name);
      // isDirectory() is false for a symlink, so a link loop cannot be walked.
      if (e.isDirectory()) {
        if (SKIP_DIRS.has(e.name)) continue;
        walk(full, depth + 1);
        continue;
      }
      if (!e.isFile()) continue;
      const lower = e.name.toLowerCase();
      if (!EXTENSIONS.has(path.extname(lower)) && !NAMED.has(lower)) continue;
      out.push(full);
    }
  };
  walk(abs, 0);
  return { files: out, truncated };
}

/**
 * Scan every collected file.
 *
 * A file that is too large or unreadable is REPORTED, never skipped silently:
 * "we did not read it" and "it was clean" must not look the same, which is the
 * rule this codebase wrote down after the extension review.
 */
export function scanTree(root, { maxFiles = DEFAULT_MAX_FILES } = {}) {
  const found = collect(root, { maxFiles });
  if (found.error) return { ok: false, error: "bad-path", detail: found.error };

  const files = [];
  const skipped = [];
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };

  for (const abs of found.files) {
    const rel = path.relative(process.cwd(), abs) || path.basename(abs);
    let text;
    try { text = fs.readFileSync(abs, "utf8"); }
    catch (e) { skipped.push({ file: rel, reason: "could not be read" }); continue; }

    const r = scanSkill({ content: text, filename: path.basename(abs) });
    if (!r.ok) {
      skipped.push({ file: rel, reason: r.error === "too-large" ? `larger than ${MAX_INPUT / 1024} KB` : r.error });
      continue;
    }
    for (const s of SEVERITIES) counts[s] += r.counts[s];
    if (r.findings.length) files.push({ file: rel, kind: r.kind, verdict: r.verdict, findings: r.findings });
  }

  const verdict = counts.critical > 0 ? "fail" : (counts.high > 0 || counts.medium > 0) ? "warn" : "pass";
  const sample = scanSkill({ content: "x", filename: "a.md" });

  return {
    ok: true,
    root: path.resolve(root),
    scanned: found.files.length - skipped.length,
    truncated: found.truncated,
    skipped,
    counts, verdict,
    files,
    disclaimer: sample.disclaimer,
    notSmartContractAudit: sample.notSmartContractAudit,
  };
}

/* ------------------------------- rendering ------------------------------- */

const C = process.stdout.isTTY && !process.env.NO_COLOR
  ? { r: "\x1b[31m", y: "\x1b[33m", g: "\x1b[32m", d: "\x1b[2m", B: "\x1b[1m", x: "\x1b[0m" }
  : { r: "", y: "", g: "", d: "", B: "", x: "" };

const SEV_COLOR = { critical: C.r, high: C.r, medium: C.y, low: C.d, info: C.d };

export function render(res) {
  const L = [];
  L.push("");
  L.push(`${C.B}Agent Config Scan${C.x} ${C.d}${res.root}${C.x}`);
  L.push(`${C.d}${res.scanned} file(s) read${res.truncated ? " (list truncated)" : ""}${C.x}`);
  L.push("");

  for (const f of res.files) {
    L.push(`${C.B}${f.file}${C.x} ${C.d}(${f.kind})${C.x}`);
    for (const x of f.findings) {
      const c = SEV_COLOR[x.severity] || "";
      L.push(`  ${c}${x.severity.toUpperCase().padEnd(8)}${C.x} ${x.title} ${C.d}${x.id} · line ${x.line}${C.x}`);
      L.push(`           ${C.d}${x.evidence}${C.x}`);
      L.push(`           ${x.why}`);
      L.push(`           ${C.B}Fix:${C.x} ${x.fix}`);
      L.push("");
    }
  }

  if (res.skipped.length) {
    L.push(`${C.y}Not read${C.x} ${C.d}— absence of a finding here proves nothing${C.x}`);
    for (const s of res.skipped) L.push(`  ${s.file} ${C.d}— ${s.reason}${C.x}`);
    L.push("");
  }

  const c = res.counts;
  const line = SEVERITIES.filter((s) => c[s]).map((s) => `${c[s]} ${s}`).join(", ") || "nothing matched";
  const tint = res.verdict === "fail" ? C.r : res.verdict === "warn" ? C.y : C.g;
  L.push(`${tint}${C.B}${res.verdict.toUpperCase()}${C.x} — ${line}`);
  L.push("");
  L.push(`${C.d}${res.disclaimer}${C.x}`);
  L.push(`${C.d}${res.notSmartContractAudit}${C.x}`);
  L.push("");
  return L.join("\n");
}

/**
 * Exit code for a gate.
 *
 * Distinct from the scan command's on purpose and for the same reason: 1 means
 * "we found something at or above your gate", 2 means "the scan never ran".
 * A pipeline must never read those as the same event.
 */
export function gate(res, failOn) {
  if (failOn === "none") return 0;
  const cut = SEVERITIES.indexOf(failOn);
  if (cut < 0) return 2;
  for (let i = 0; i <= cut; i++) if (res.counts[SEVERITIES[i]]) return 1;
  /* A file that was too large or unreadable, or a list that was cut short, is
     code nobody reviewed. Padding a malicious mcp.json past the size limit
     used to turn a critical into exit 0. Not a pass: exit 2, could not run. */
  if ((res.skipped && res.skipped.length) || res.truncated) return 2;
  return 0;
}

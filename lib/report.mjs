/**
 * Turning a result into something a human, a pipeline or a code-scanning tab
 * can read. No analysis happens here — only presentation.
 */
import path from "node:path";
import { SEVERITIES, SARIF_LEVEL } from "./gate.mjs";

const C = {
  reset: "\x1b[0m", dim: "\x1b[2m", bold: "\x1b[1m",
  critical: "\x1b[31m", high: "\x1b[31m", medium: "\x1b[33m", low: "\x1b[36m", info: "\x1b[2m",
  ok: "\x1b[32m",
};
const useColour = () => process.stdout.isTTY && !process.env.NO_COLOR;
const paint = (s, colour) => (useColour() ? colour + s + C.reset : s);

/** The terminal report. Worst first, and never more than the eye can hold. */
export function table(result, { limit = 25 } = {}) {
  const lines = [];
  const total = SEVERITIES.reduce((n, s) => n + result.counts[s], 0);

  const sl = result.slither || null;
  lines.push("");
  lines.push(paint(`  ${result.files} file(s) analysed by engine ${result.engine.version} · ${result.engine.detectors ?? "?"} detectors`, C.dim));
  if (sl && sl.ran) {
    lines.push(paint(`  + Slither ${sl.version} (${sl.framework === "files" ? "plain files" : sl.framework}) · ${sl.findings.length} finding(s) · `, C.dim) +
      paint(`${sl.confirmed} confirmed by both engines`, C.ok));
  }
  lines.push("");

  if (!total) {
    lines.push(paint("  ✓ nothing found", C.ok));
  } else {
    lines.push("  " + SEVERITIES.map((s) => paint(`${result.counts[s]} ${s}`, C[s])).join(paint("  ·  ", C.dim)));
    lines.push("");
    for (const f of result.findings.slice(0, limit)) {
      /* The mark goes on the TITLE line, where the eye already is. A
         confirmation printed three lines further down is a confirmation
         nobody reads. */
      const both = f.confirmedBy && f.confirmedBy.length ? paint("  ✓ also found by Slither", C.ok) : "";
      lines.push(`  ${paint(f.sev.toUpperCase().padEnd(8), C[f.sev])} ${f.title}${both}`);
      lines.push(paint(`           ${f.file}:${f.line}  ${f.id}${f.slitherChecks ? `  ·  slither: ${f.slitherChecks.join(", ")}` : ""}`, C.dim));
      if (f.detail) lines.push(paint(`           ${String(f.detail).slice(0, 150)}`, C.dim));
    }
    if (result.findings.length > limit) {
      lines.push(paint(`  … and ${result.findings.length - limit} more — use --json for all of them`, C.dim));
    }
  }

  if (sl && sl.ran) {
    const only = sl.findings.filter((f) => !(f.confirmedBy && f.confirmedBy.length));
    lines.push("");
    lines.push(paint(`  Slither only — ${only.length} finding(s) the SaferICO engine did not report`, C.bold));
    for (const f of only.slice(0, limit)) {
      lines.push(`  ${paint(f.sev.toUpperCase().padEnd(8), C[f.sev])} ${f.title}`);
      lines.push(paint(`           ${f.file}:${f.line}  slither:${f.check}${f.confidence ? `  (confidence ${String(f.confidence).toLowerCase()})` : ""}`, C.dim));
    }
    if (only.length > limit) lines.push(paint(`  … and ${only.length - limit} more — use --json for all of them`, C.dim));
    if (sl.gate === "off") lines.push(paint("  (report only — Slither findings do not affect the gate)", C.dim));
    /* The verdict below reads THESE numbers, not the SaferICO line above —
       printed, so "5 high" over a reason that says "6 high" is explained. */
    else if (only.length) lines.push(paint("  gate reads SaferICO + Slither-only: " + SEVERITIES.map((s) => `${sl.counts[s]} ${s}`).join(" · "), C.dim));
    for (const e of sl.errors || []) lines.push(paint(`  note: ${e}`, C.medium));
  } else if (sl && !sl.ran) {
    /* Never a silent skip: the reader asked for two engines and got one. */
    lines.push("");
    lines.push(paint(`  ⚠ Slither did not run — this result is from the SaferICO engine alone.`, C.medium));
    lines.push(paint(`    ${sl.error}`, C.medium));
    if (sl.hint) lines.push(paint(`    ${sl.hint}`, C.dim));
  }

  lines.push("");
  const verdictColour = result.gate.verdict === "pass" ? C.ok : C.critical;
  lines.push(`  ${paint(result.gate.verdict.toUpperCase(), verdictColour)}  ${paint(result.gate.reason, C.dim)}`);
  if (result.score !== null && result.score !== undefined) {
    lines.push(paint(`  score ${result.score}/100`, C.dim));
  }
  lines.push("");
  return lines.join("\n");
}

/** SARIF 2.1.0, for GitHub code scanning and anything else that reads it. */

/**
 * A SARIF artifact URI, resolved the way the consumer resolves it.
 *
 * Findings carry a path relative to the DIRECTORY that was scanned, which is
 * what a terminal report wants. SARIF is not read from that directory:
 * github/codeql-action/upload-sarif resolves every uri against the repository
 * root. So `saferico scan ./contracts --sarif` wrote uri "Token.sol", GitHub
 * looked for /Token.sol, found nothing, and dropped the result — leaving a
 * Security tab that is empty in exactly the way a clean scan is empty. Every
 * finding silently discarded, and the failure mode is a green-looking page.
 *
 * So: re-base onto the process's working directory, which in a CI job is the
 * checkout root. If the scan target sits outside it there is no honest
 * repo-relative path, and the original is kept rather than emitting a `../`
 * uri that no consumer can resolve either.
 */
function sarifUri(file, target) {
  if (!target) return file;
  try {
    const abs = path.resolve(target, file);
    const rel = path.relative(process.cwd(), abs).split(path.sep).join("/");
    return rel && !rel.startsWith("..") && !path.isAbsolute(rel) ? rel : file;
  } catch (e) { return file; }
}

export function toSarif(result) {
  const rules = new Map();
  for (const f of result.findings) {
    if (rules.has(f.id)) continue;
    rules.set(f.id, {
      id: f.id,
      name: f.id,
      shortDescription: { text: f.title || f.id },
      fullDescription: { text: f.description || f.title || f.id },
      defaultConfiguration: { level: SARIF_LEVEL[f.sev] || "note" },
      properties: {
        "security-severity": { critical: "9.5", high: "7.5", medium: "5.0", low: "3.0", info: "1.0" }[f.sev] || "1.0",
        tags: ["security", "solidity", f.sev].concat(f.swc ? [`SWC-${f.swc}`] : []).concat(f.cwe ? [`CWE-${f.cwe}`] : []),
      },
    });
  }
  const runs = [{
    tool: { driver: {
      name: "SaferICO",
      informationUri: "https://saferico.com",
      version: String(result.engine.version),
      rules: [...rules.values()],
    } },
    results: result.findings.map((f) => ({
      ruleId: f.id,
      level: SARIF_LEVEL[f.sev] || "note",
      message: { text: (f.detail ? `${f.title} — ${f.detail}` : f.title || f.id) +
        (f.slitherChecks ? ` [also found by Slither: ${f.slitherChecks.join(", ")}]` : "") },
      locations: [{ physicalLocation: {
        artifactLocation: { uri: sarifUri(f.file, result.target) },
        region: { startLine: f.line || 1 },
      } }],
      ...(f.confirmedBy && f.confirmedBy.length ? { properties: { confirmedBy: ["saferico", ...f.confirmedBy] } } : {}),
    })),
  }];

  /* Slither gets its own run — a tool is named once, honestly — and carries
     only what Slither found ALONE. A pair both engines found is already one
     alert above with the confirmation on it; emitting it twice would turn
     agreement into duplicate noise in the Security tab. */
  const sl = result.slither;
  if (sl && sl.ran) {
    const only = sl.findings.filter((f) => !(f.confirmedBy && f.confirmedBy.length));
    const srules = new Map();
    for (const f of only) {
      if (srules.has(f.check)) continue;
      srules.set(f.check, {
        id: f.check, name: f.check,
        shortDescription: { text: f.title },
        helpUri: "https://github.com/crytic/slither/wiki/Detector-Documentation",
        defaultConfiguration: { level: SARIF_LEVEL[f.sev] || "note" },
        properties: { "security-severity": { high: "7.5", medium: "5.0", low: "3.0", info: "1.0" }[f.sev] || "1.0", tags: ["security", "solidity", "slither"] },
      });
    }
    runs.push({
      tool: { driver: { name: "Slither", informationUri: "https://github.com/crytic/slither", version: String(sl.version), rules: [...srules.values()] } },
      results: only.map((f) => ({
        ruleId: f.check,
        level: SARIF_LEVEL[f.sev] || "note",
        message: { text: f.detail || f.title },
        locations: [{ physicalLocation: {
          artifactLocation: { uri: sarifUri(f.file, result.target) },
          region: { startLine: f.line || 1 },
        } }],
      })),
    });
  }

  return { $schema: "https://json.schemastore.org/sarif-2.1.0.json", version: "2.1.0", runs };
}

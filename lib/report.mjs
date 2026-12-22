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
      if (f.snippet) lines.push(paint(`           > ${f.snippet.slice(0, 120)}`, C.dim));
      if (f.precision) lines.push(paint(`           downgraded from ${f.precision.was}: ${f.precision.reason}`, C.dim));
      const more = (f.locations || []).filter((l) => l.line !== f.line);
      if (more.length) lines.push(paint(`           also at line${more.length > 1 ? "s" : ""} ${more.slice(0, 12).map((l) => l.line).join(", ")}${more.length > 12 ? ` and ${more.length - 12} more` : ""}`, C.dim));
      if (f.source === "saferico-cli") lines.push(paint(`           (local detector in this package)`, C.dim));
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

  const pr = result.precision;
  if (pr && pr.applied && (pr.dropped.length || pr.downgraded.length)) {
    lines.push("");
    lines.push(paint(`  precision pass: ${pr.dropped.length} finding(s) removed and ${pr.downgraded.length} downgraded because the source shows they do not apply.`, C.dim));
    lines.push(paint(`  Every one is listed with its reason in --json and --markdown; --raw shows the engine alone.`, C.dim));
  }
  if (result.suppressed && result.suppressed.length) {
    lines.push("");
    lines.push(paint(`  Suppressed — ${result.suppressed.length} reviewed finding(s), not counted by the gate`, C.bold));
    for (const f of result.suppressed.slice(0, limit)) {
      lines.push(paint(`  ${f.sev.toUpperCase().padEnd(8)} ${f.title}  ${f.file}:${f.line}  (${f.suppressed.by}: ${f.suppressed.reason})`, C.dim));
    }
    if (result.suppressed.length > limit) lines.push(paint(`  … and ${result.suppressed.length - limit} more`, C.dim));
  }
  for (const w of result.warnings || []) lines.push(paint(`  note: ${w}`, C.medium));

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
  for (const f of [...result.findings, ...(result.suppressed || [])]) {
    if (rules.has(f.id)) continue;
    rules.set(f.id, {
      id: f.id,
      name: f.id,
      shortDescription: { text: f.title || f.id },
      fullDescription: { text: f.description || f.title || f.id },
      defaultConfiguration: { level: SARIF_LEVEL[f.sev] || "note" },
      properties: {
        "security-severity": { critical: "9.5", high: "7.5", medium: "5.0", low: "3.0", info: "1.0" }[f.sev] || "1.0",
        /* The engine already writes "SWC-104" / "CWE-252"; prefixing again
           produced "SWC-SWC-104" tags. Normalise to one prefix either way. */
        tags: ["security", "solidity", f.sev]
          .concat(f.swc ? [`SWC-${String(f.swc).replace(/^SWC-/i, "")}`] : [])
          .concat(f.cwe ? [`CWE-${String(f.cwe).replace(/^CWE-/i, "")}`] : []),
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
    results: [...result.findings, ...(result.suppressed || [])].map((f) => {
      const props = {};
      if (f.confirmedBy && f.confirmedBy.length) props.confirmedBy = ["saferico", ...f.confirmedBy];
      if (f.confidence) props.confidence = f.confidence;
      if (f.precision) props.downgradedFrom = f.precision.was;
      if (f.source) props.source = f.source;
      return {
        ruleId: f.id,
        level: SARIF_LEVEL[f.sev] || "note",
        message: { text: (f.detail ? `${f.title} — ${f.detail}` : f.title || f.id) +
          (f.slitherChecks ? ` [also found by Slither: ${f.slitherChecks.join(", ")}]` : "") +
          (f.precision ? ` [downgraded from ${f.precision.was}: ${f.precision.reason}]` : "") },
        locations: [{ physicalLocation: {
          artifactLocation: { uri: sarifUri(f.file, result.target) },
          region: { startLine: f.line || 1 },
        } }],
        /* Every other instance of the same finding, so the Security tab can
           step through them without one alert per line. */
        ...((f.locations || []).some((l) => l.line !== f.line) ? { relatedLocations: f.locations.filter((l) => l.line !== f.line).slice(0, 100).map((l, i) => ({
          id: i + 1,
          physicalLocation: { artifactLocation: { uri: sarifUri(f.file, result.target) }, region: { startLine: l.line } },
          message: { text: l.note || f.title },
        })) } : {}),
        /* A reviewed finding is sent as a SUPPRESSED result: GitHub shows it
           as dismissed, with the team's reason, instead of not at all. */
        ...(f.suppressed ? { suppressions: [{ kind: f.suppressed.by === "inline" ? "inSource" : "external", justification: f.suppressed.reason }] } : {}),
        ...(Object.keys(props).length ? { properties: props } : {}),
      };
    }),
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

/* ------------------------------ markdown ------------------------------ */

const mdEscape = (s) => String(s == null ? "" : s).replace(/\|/g, "\\|").replace(/\r?\n/g, " ");

/**
 * A report a person can paste into a pull request, an audit contest
 * submission or an issue: summary, findings worst first with the offending
 * line, then what the precision pass took out and what the team suppressed —
 * so a reader sees exactly what was waved through, and why.
 */
export function markdown(result, { title = "SaferICO scan" } = {}) {
  const L = [];
  const total = SEVERITIES.reduce((n, s) => n + result.counts[s], 0);
  L.push(`# ${title}`, "");
  L.push(`**${result.gate.verdict.toUpperCase()}** — ${mdEscape(result.gate.reason)}`, "");
  L.push(`- Files analysed: ${result.files}`);
  L.push(`- Engine: ${result.engine.version} · ${result.engine.detectors ?? "?"} detectors · run locally, nothing uploaded`);
  if (result.slither && result.slither.ran) L.push(`- Second engine: Slither ${result.slither.version}, ${result.slither.confirmed} finding(s) confirmed by both`);
  L.push("");
  L.push("| Critical | High | Medium | Low | Info |", "| --- | --- | --- | --- | --- |");
  L.push(`| ${SEVERITIES.map((s) => result.counts[s]).join(" | ")} |`, "");
  if (!total) L.push("No findings.", "");
  let n = 0;
  for (const sev of SEVERITIES) {
    const list = result.findings.filter((f) => f.sev === sev);
    if (!list.length) continue;
    L.push(`## ${sev[0].toUpperCase() + sev.slice(1)} (${list.length})`, "");
    for (const f of list) {
      n++;
      L.push(`### ${n}. ${mdEscape(f.title)} — \`${f.id}\``, "");
      L.push(`\`${f.file}:${f.line}\`${f.fn ? ` · \`${f.fn}()\`` : ""} · ${f.confidence || "located"}${f.confirmedBy && f.confirmedBy.length ? " · ✓ also found by Slither" : ""}${f.source === "saferico-cli" ? " · local detector" : ""}`, "");
      if (f.snippet) L.push("```solidity", f.snippet, "```", "");
      if (f.detail) L.push(mdEscape(f.detail), "");
      if (f.description && f.description !== f.detail) L.push(`> ${mdEscape(f.description)}`, "");
      if (f.precision) L.push(`_Downgraded from ${f.precision.was}: ${mdEscape(f.precision.reason)}_`, "");
      const more = (f.locations || []).filter((l) => l.line !== f.line);
      if (more.length) L.push(`Also at: ${more.slice(0, 30).map((l) => `\`${f.file}:${l.line}\``).join(", ")}${more.length > 30 ? ` and ${more.length - 30} more` : ""}`, "");
    }
  }
  const pr = result.precision;
  if (pr && pr.applied && pr.dropped.length) {
    L.push(`## Removed by the precision pass (${pr.dropped.length})`, "");
    L.push("The engine reported these; the source shows they do not apply. Rerun with `--raw` to see the engine alone.", "");
    L.push("| Detector | Was | Where | Why |", "| --- | --- | --- | --- |");
    for (const d of pr.dropped) L.push(`| ${d.id} ${mdEscape(d.title)} | ${d.severity} | \`${d.file}:${d.line}\`${d.fn ? ` ${d.fn}()` : ""} | ${mdEscape(d.reason)} |`);
    L.push("");
  }
  if (result.suppressed && result.suppressed.length) {
    L.push(`## Suppressed by the team (${result.suppressed.length})`, "");
    L.push("| Detector | Severity | Where | By | Reason |", "| --- | --- | --- | --- | --- |");
    for (const f of result.suppressed) L.push(`| ${f.id} ${mdEscape(f.title)} | ${f.sev} | \`${f.file}:${f.line}\` | ${f.suppressed.by} | ${mdEscape(f.suppressed.reason)} |`);
    L.push("");
  }
  L.push("---", "A scan is not an audit: business logic, economic design and key management are out of its reach. https://saferico.com", "");
  return L.join("\n");
}

/* ------------------------- GitHub annotations ------------------------- */

/**
 * `::error file=…,line=…::…` lines. A GitHub Actions log turns each into an
 * annotation on the pull request's diff — no SARIF upload, no Advanced
 * Security licence, no extra step.
 */
export function githubAnnotations(result) {
  const esc = (s) => String(s).replace(/%/g, "%25").replace(/\r/g, "%0D").replace(/\n/g, "%0A");
  const prop = (s) => esc(s).replace(/:/g, "%3A").replace(/,/g, "%2C");
  const level = { critical: "error", high: "error", medium: "warning", low: "notice", info: "notice" };
  return result.findings.map((f) => {
    const file = sarifUri(f.file, result.target);
    const more = (f.locations || []).filter((l) => l.line !== f.line).map((l) => l.line);
    const also = more.length ? ` (also at line${more.length > 1 ? "s" : ""} ${more.slice(0, 20).join(", ")}${more.length > 20 ? ", …" : ""})` : "";
    return `::${level[f.sev] || "notice"} file=${prop(file)},line=${f.line || 1},title=${prop(`${f.id} ${f.title}`)}::${esc(`[${f.sev}] ${f.detail || f.title}${also}`)}`;
  }).join("\n") + (result.findings.length ? "\n" : "");
}

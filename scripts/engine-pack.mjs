#!/usr/bin/env node
/**
 * Build the precision pack: the CLI's precision pass and local detectors as one
 * plain-script block that the hosted engine (saferico_saas upload/sfi-engine.js
 * and scan.html's inline copy) can carry inside its own IIFE.
 *
 * One source of truth: lib/solidity, lib/precision, lib/local-logic,
 * lib/local and lib/locate are rewritten module by module into function scopes (their names
 * overlap, so they cannot share one), and the glue below maps the engine's
 * finding shape onto the CLI's and back.
 *
 *   node scripts/engine-pack.mjs            print the block to stdout
 *   node scripts/engine-pack.mjs --out f    write it to f
 */
import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const ORDER = ["solidity", "precision", "local-logic", "local", "locate"];
const PKG = JSON.parse(fs.readFileSync(path.join(ROOT, "package.json"), "utf8"));

let rev = "";
/* The last commit that touched the packed modules, so the stamp moves only
   when the packed code does. */
try {
  rev = execFileSync("git", ["log", "-1", "--format=%h", "--", ...ORDER.map((n) => `lib/${n}.mjs`)], { cwd: ROOT, encoding: "utf8" }).trim();
} catch (e) { rev = "unknown"; }

function convert(name) {
  let src = fs.readFileSync(path.join(ROOT, "lib", `${name}.mjs`), "utf8");
  const exported = [];
  src = src.replace(/^import\s*\{([^}]*)\}\s*from\s*"\.\/([\w-]+)\.mjs";\s*$/gm, (_, names, mod) => {
    if (!ORDER.includes(mod)) throw new Error(`${name}.mjs imports ${mod}, which the pack does not carry`);
    if (/\bas\b/.test(names)) throw new Error(`${name}.mjs renames an import; the pack does not support that`);
    return `  const {${names.trim()}} = M[${JSON.stringify(mod)}];`;
  });
  if (/^\s*import\s/m.test(src)) throw new Error(`${name}.mjs has an import the pack cannot rewrite`);
  src = src.replace(/^export\s+\{([^}]*)\};\s*$/gm, (_, names) => {
    for (const n of names.split(",").map((s) => s.trim()).filter(Boolean)) exported.push(n);
    return "";
  });
  src = src.replace(/^export\s+(function|const|let|class)\s+([A-Za-z_$][\w$]*)/gm, (_, kw, n) => { exported.push(n); return `${kw} ${n}`; });
  if (/^\s*export\b/m.test(src)) throw new Error(`${name}.mjs has an export the pack cannot rewrite`);
  const uniq = [...new Set(exported)];
  return `  M[${JSON.stringify(name)}] = (function () {\n${src.replace(/\s+$/, "")}\n  return { ${uniq.map((n) => `${n}: ${n}`).join(", ")} };\n  })();`;
}

const GLUE = String.raw`
  /* ── glue: the engine's finding shape <-> the pass's ─────────────────── */
  const SEV = ["critical", "high", "medium", "low", "info"];
  /* One root cause, one finding: the engine reports an unchecked call under
     several ids depending on the call's shape. */
  const SAME = { "SAFE-0026": ["SAFE-0026", "SAFE-0131", "SAFE-0310"], "SAFE-0017": ["SAFE-0017"], "SAFE-0068": ["SAFE-0068", "SAFE-0249"] };

  /* Never invent a line: the named function's declaration, then a "line N"
     the detector stated itself, then line 1. */
  function lineFor(source, f) {
    if (f && f.fn) {
      const re = new RegExp("function\\s+" + String(f.fn).replace(/[^\w$]/g, "") + "\\s*\\(");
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

  /* Every instance on its own line (lib/locate.mjs), as saferico-cli's
     attachLocations does: an instance joins the finding of its class in the
     same function, else a file-level one; otherwise it becomes a finding for
     its function, through the precision pass. Only ids the database carries. */
  function attach(findings, source, db) {
    let found;
    try { found = M.locate.locate(M.solidity.parse(source)); } catch (e) { return { findings: findings, dropped: [], downgraded: [] }; }
    const fresh = new Map();
    found.forEach(function (x) {
      const c = M.locate.CLASSES[x.cls];
      if (!c) return;
      const mine = findings.filter(function (f) { return c.ids.indexOf(f.id) >= 0; });
      const target = mine.find(function (f) { return f.fn && f.fn === x.fn; }) || mine.find(function (f) { return !f.fn; }) || (c.sev ? mine[0] : null);
      if (target) { (target.locations = target.locations || []).push({ line: x.line, fn: x.fn, note: x.note }); return; }
      const meta = c.create && db[c.create];
      if (!meta) return;
      const key = c.create + "|" + x.fn;
      if (!fresh.has(key)) {
        fresh.set(key, {
          sev: c.sev || meta.s, id: c.create, swc: meta.w, cwe: meta.cwe, category: meta.c,
          title: meta.t, status: "detected", detail: x.note, description: meta.d,
          remediation: "", fixCode: meta.fix, poc: meta.poc || "", references: meta.ref,
          fn: x.fn, alsoMatched: [], line: x.line, file: "source.sol", source: "precision-pack", locations: [],
        });
      }
      fresh.get(key).locations.push({ line: x.line, fn: x.fn, note: x.note });
    });
    let dropped = [], downgraded = [];
    if (fresh.size) {
      const out = M.precision.refine(Array.from(fresh.values()), source, null);
      findings = findings.concat(out.kept);
      dropped = out.dropped; downgraded = out.downgraded;
    }
    findings.forEach(function (f) {
      if (!f.locations) return;
      const byLine = new Map();
      f.locations.forEach(function (l) { if (!byLine.has(l.line)) byLine.set(l.line, l); });
      f.locations = Array.from(byLine.values()).sort(function (a, b) { return a.line - b.line; });
      if (!f.fn && (!f.line || f.line <= 1)) f.line = f.locations[0].line;
    });
    return { findings: findings, dropped: dropped, downgraded: downgraded };
  }

  /**
   * Add the local detectors' findings and run the precision pass over one
   * file's engine findings. Only ids the database carries are added, so every
   * finding still resolves to a SAFE entry, a fix and a reference.
   * @returns {{findings: object[], precision: object}}
   */
  function apply(engineFindings, source, db) {
    db = db || {};
    const work = engineFindings.map(function (f) {
      return Object.assign({}, f, { line: lineFor(source, f), file: "source.sol" });
    });
    const have = new Set(work.map(function (f) { return f.id + "|" + (f.fn || ""); }));
    const added = [];
    M.local.localFindings(source, { db: db }).forEach(function (l) {
      const meta = db[l.id];
      if (!meta) return;
      const twins = SAME[l.id] || [l.id];
      if (twins.some(function (id) { return have.has(id + "|" + (l.fn || "")) || have.has(id + "|"); })) return;
      have.add(l.id + "|" + (l.fn || ""));
      added.push(l.id);
      work.push({
        sev: l.sev, id: l.id, swc: meta.w, cwe: meta.cwe, category: meta.c,
        title: meta.t, status: "detected", detail: l.detail, description: meta.d,
        remediation: "", fixCode: meta.fix, poc: meta.poc || "", references: meta.ref,
        fn: l.fn || "", alsoMatched: [], line: l.line, file: "source.sol", source: "precision-pack",
      });
    });
    const out = M.precision.refine(work, source, null);
    const loc = attach(out.kept, source, db);
    out.kept = loc.findings;
    out.dropped = out.dropped.concat(loc.dropped);
    out.downgraded = out.downgraded.concat(loc.downgraded);
    const findings = out.kept.map(function (f) {
      const g = Object.assign({}, f);
      delete g.file;
      return g;
    });
    findings.sort(function (a, b) { return (SEV.indexOf(a.sev) - SEV.indexOf(b.sev)) || a.id.localeCompare(b.id); });
    const strip = function (n) { const c = Object.assign({}, n); delete c.file; return c; };
    return {
      findings: findings,
      precision: { applied: true, pack: PACK_VERSION, rules: M.precision.RULE_COUNT(), added: added,
                   dropped: out.dropped.map(strip), downgraded: out.downgraded.map(strip) },
    };
  }
`;

const body = ORDER.map(convert).join("\n\n");
const block = `  /* ==================================================================
     PRECISION PACK — GENERATED from saferico-cli ${PKG.version} (${rev}) by
     scripts/engine-pack.mjs. Do not hand-edit: change the CLI and rebuild.

     The local detectors for the classes the database has no structural
     detector for on their plainest example, and the precision pass that
     takes back what the source itself disproves (a guard next to the
     shape, a body-less interface declaration, a burn before the payout).
     Every drop and downgrade is listed in result.precision.
     ================================================================== */
  var SFI_PRECISION = (function () {
  "use strict";
  const M = {};
  const PACK_VERSION = ${JSON.stringify(`${PKG.version}+${rev}`)};

${body}
${GLUE}
  return { apply: apply, version: PACK_VERSION, rules: M.precision.RULE_COUNT() };
  })();
`;

const i = process.argv.indexOf("--out");
if (i > 0) fs.writeFileSync(process.argv[i + 1], block);
else process.stdout.write(block);

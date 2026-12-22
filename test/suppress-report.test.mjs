import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { parseInline, applySuppressions, loadIgnoreFile, buildBaseline, loadBaseline } from "../lib/suppress.mjs";
import { toSarif, markdown, githubAnnotations } from "../lib/report.mjs";

const F = (id, line, fn = null, sev = "high") => ({ id, sev, title: id, file: "a.sol", line, fn, detail: "d" });

test("inline: next-line skips comments and blank lines, ids and reason are read", () => {
  const src = "contract A {\n  // saferico-disable-next-line SAFE-0006, SAFE-0053 -- minter is a timelock\n  // another comment\n\n  function mint() external {}\n}";
  const d = parseInline(src);
  assert.equal(d.length, 1);
  assert.equal(d[0].line, 5);
  assert.deepEqual(d[0].ids, ["SAFE-0006", "SAFE-0053"]);
  assert.equal(d[0].reason, "minter is a timelock");
});

test("inline: a directive inside a string is not a directive", () => {
  assert.equal(parseInline(`string s = "saferico-disable-file";`).length, 0);
});

test("inline: start/end covers a range of lines", () => {
  const src = "a\n// saferico-disable-start SAFE-0001 -- legacy block\nb\nc\n// saferico-disable-end SAFE-0001\nd";
  const out = applySuppressions([F("SAFE-0001", 3), F("SAFE-0001", 4), F("SAFE-0001", 6), F("SAFE-0002", 3)], { sources: { "a.sol": src } });
  assert.deepEqual(out.suppressed.map((f) => f.line), [3, 4]);
  assert.deepEqual(out.active.map((f) => `${f.id}:${f.line}`), ["SAFE-0001:6", "SAFE-0002:3"]);
});

test("suppressed findings leave the active list, with who and why", () => {
  const src = "contract A {\n  function f() external {} // saferico-disable-line SAFE-0001 -- reviewed\n}";
  const out = applySuppressions([F("SAFE-0001", 2), F("SAFE-0002", 2)], { sources: { "a.sol": src } });
  assert.deepEqual(out.active.map((f) => f.id), ["SAFE-0002"]);
  assert.equal(out.suppressed[0].suppressed.by, "inline");
  assert.equal(out.suppressed[0].suppressed.reason, "reviewed");
});

test("ignore file: entries without a reason or without a target are refused", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "sfi-"));
  fs.writeFileSync(path.join(dir, ".saferico-ignore.json"), JSON.stringify({ ignore: [
    { detector: "SAFE-0006", file: "src/**", reason: "timelock owner" },
    { detector: "SAFE-0001" },
    { reason: "everything" },
  ] }));
  const ig = loadIgnoreFile(dir);
  assert.equal(ig.rules.length, 1);
  assert.equal(ig.warnings.length, 2);
  const out = applySuppressions([{ ...F("SAFE-0006", 3), file: "src/T.sol" }, F("SAFE-0006", 3)], { rules: ig.rules });
  assert.equal(out.suppressed.length, 1);
  assert.equal(out.suppressed[0].file, "src/T.sol");
});

test("baseline is a multiset keyed by detector, file and function", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "sfi-"));
  const doc = buildBaseline([F("SAFE-0006", 3, "mint")], { engine: "x" });
  fs.writeFileSync(path.join(dir, ".saferico-baseline.json"), JSON.stringify(doc));
  const bl = loadBaseline(dir);
  const out = applySuppressions([F("SAFE-0006", 40, "mint"), F("SAFE-0006", 41, "mint")], { baseline: bl });
  assert.equal(out.suppressed.length, 1, "line moved: still the same finding");
  assert.equal(out.active.length, 1, "a second one is new");
});

const result = (extra = {}) => ({
  target: process.cwd(), files: 1, engine: { version: "v", detectors: 1 },
  counts: { critical: 0, high: 1, medium: 0, low: 0, info: 0 },
  gate: { verdict: "fail", reason: "1 high" },
  findings: [{ ...F("SAFE-0026", 7, "pay"), swc: "SWC-104", cwe: "CWE-252", confidence: "located", snippet: "who.call(\"\");" }],
  precision: { applied: true, dropped: [{ id: "SAFE-0006", title: "t", severity: "critical", file: "a.sol", line: 1, fn: "mint", rule: "bodiless", reason: "declared | only" }], downgraded: [] },
  suppressed: [{ ...F("SAFE-0001", 3), suppressed: { by: "inline", reason: "reviewed" } }],
  ...extra,
});

test("SARIF: tags carry one prefix, suppressed findings are suppressed results", () => {
  const s = toSarif(result());
  const rule = s.runs[0].tool.driver.rules.find((r) => r.id === "SAFE-0026");
  assert.ok(rule.properties.tags.includes("SWC-104"));
  assert.ok(!rule.properties.tags.some((t) => /SWC-SWC|CWE-CWE/.test(t)));
  const sup = s.runs[0].results.find((r) => r.ruleId === "SAFE-0001");
  assert.equal(sup.suppressions[0].kind, "inSource");
  assert.equal(sup.suppressions[0].justification, "reviewed");
});

test("markdown: findings, what the precision pass removed, and what the team suppressed", () => {
  const md = markdown(result());
  assert.match(md, /## High \(1\)/);
  assert.match(md, /```solidity\nwho\.call/);
  assert.match(md, /Removed by the precision pass \(1\)/);
  assert.match(md, /declared \\\| only/, "a pipe in a reason must not break the table");
  assert.match(md, /Suppressed by the team \(1\)/);
});

test("GitHub annotations escape what the workflow command syntax would misread", () => {
  const r = result();
  r.findings[0].detail = "a: b, c\nnext 100%";
  const out = githubAnnotations(r);
  assert.match(out, /^::error file=a\.sol,line=7,title=SAFE-0026 SAFE-0026::\[high\] a: b, c%0Anext 100%25\n$/);
});

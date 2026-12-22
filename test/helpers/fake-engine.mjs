/**
 * A stand-in engine for offline tests: the same two-file shape the real one
 * has (a database and a detectors bundle), served from 127.0.0.1 with a
 * manifest whose sha-256 values are computed here, so the CLI's download,
 * verification and sandbox paths all run for real.
 *
 * Its "detectors" are a handful of regexes chosen to reproduce the real
 * engine's known false alarms (an interface's mint, an internal helper, a
 * guarded withdraw) next to real bugs, which is what the precision pass and
 * the CLI features need to be tested against.
 */
import http from "node:http";
import crypto from "node:crypto";

export const DB_JS = `var SAFE_DB = {
  "SAFE-0001": { t: "Classic Single-Function Reentrancy", s: "critical", c: "Reentrancy", w: "SWC-107", cwe: "CWE-841", d: "External call before state update." },
  "SAFE-0006": { t: "Missing Access Control on Privileged Function", s: "critical", c: "Access Control", w: "SWC-105", cwe: "CWE-284", d: "No access control." },
  "SAFE-0016": { t: "Integer Overflow / Underflow (pre-0.8 or unchecked)", s: "critical", c: "Arithmetic", w: "SWC-101", cwe: "CWE-190", d: "Wraps." },
  "SAFE-0017": { t: "Division Before Multiplication Precision Loss", s: "medium", c: "Arithmetic", w: "SWC-101", cwe: "CWE-682", d: "Truncates." },
  "SAFE-0026": { t: "Unchecked Low-Level Call Return Value", s: "high", c: "External Calls", w: "SWC-104", cwe: "CWE-252", d: "Ignored bool." },
  "SAFE-0068": { t: "Duplicate Claim / Claim Without State Update", s: "high", c: "Logic", w: "SWC-107", cwe: "CWE-841", d: "Pays twice." },
  "SAFE-0067": { t: "Reward Inflation / Incorrect Reward Accounting", s: "high", c: "DeFi", w: null, cwe: null, d: "Rewards." }
};`;

export const DETECTORS_JS = `var SAFE_DETECTORS = { count: 7 };
var SaferICOEngine = { analyze: function (src) {
  if (!/\\bcontract\\b|\\blibrary\\b|\\binterface\\b/.test(src)) return { error: "no contract" };
  var out = [], m, re = /function\\s+(\\w+)\\s*\\(([^)]*)\\)([^{;]*)/g;
  while ((m = re.exec(src))) {
    var name = m[1], head = m[3];
    if (/^(mint|setOwner|kill|withdraw|pay)$/.test(name) && !/only\\w+/.test(head))
      out.push({ id: "SAFE-0006", sev: "critical", title: SAFE_DB["SAFE-0006"].t, fn: name, detail: "Privileged function " + name + "() has no access control." });
  }
  if (/\\.call\\{value:/.test(src) || /\\.call\\(/.test(src)) {
    var w = /function\\s+(\\w+)[^{]*\\{[^}]*\\.call/.exec(src);
    out.push({ id: "SAFE-0001", sev: "critical", title: SAFE_DB["SAFE-0001"].t, fn: w ? w[1] : null, detail: "External call before state update." });
  }
  if (/pragma solidity \\^?0\\.[4-7]/.test(src)) out.push({ id: "SAFE-0016", sev: "critical", title: SAFE_DB["SAFE-0016"].t, fn: null, detail: "pre-0.8" });
  out.push({ id: "SAFE-0067", sev: "high", title: SAFE_DB["SAFE-0067"].t, fn: null, detail: "Reward accounting." });
  return { findings: out, contractName: (/contract\\s+(\\w+)/.exec(src) || [])[1] || null, score: 50, sloc: src.split("\\n").length };
} };`;

const sha = (s) => crypto.createHash("sha256").update(s, "utf8").digest("hex");

/** Start the fake origin. Resolves to { origin, close }. */
export function startFakeOrigin({ version = "2099.01.01" } = {}) {
  const manifest = JSON.stringify({
    latest: version,
    versions: [{
      version, createdAt: "2099-01-01",
      files: {
        detectors: { url: `/engine/${version}/sfi-engine.js`, sha256: sha(DETECTORS_JS) },
        db: { url: `/engine/${version}/scan-safedb.js`, sha256: sha(DB_JS) },
      },
    }],
  });
  const files = {
    "/engine/manifest.json": manifest,
    [`/engine/${version}/sfi-engine.js`]: DETECTORS_JS,
    [`/engine/${version}/scan-safedb.js`]: DB_JS,
  };
  const server = http.createServer((req, res) => {
    const body = files[req.url.split("?")[0]];
    if (body === undefined) { res.writeHead(404); res.end(); return; }
    res.writeHead(200, { "content-type": "application/javascript" });
    res.end(body);
  });
  return new Promise((resolve) => server.listen(0, "127.0.0.1", () => {
    const { port } = server.address();
    resolve({ origin: `http://127.0.0.1:${port}`, close: () => new Promise((r) => server.close(r)) });
  }));
}

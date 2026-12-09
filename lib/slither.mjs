/**
 * Slither as a second engine — run inside the customer's own machine or runner.
 *
 *   saferico scan ./contracts --slither            (CLI)
 *   SAFERICO_SLITHER: "on"                          (GitHub Action / sfi-ci.mjs)
 *
 * WHY A SECOND ENGINE AT ALL
 * One engine's finding is a claim. The same issue found independently by two
 * engines built by different teams, with different methods, is evidence — and
 * it is the cheapest evidence there is, because both engines are free and both
 * run on hardware the customer already pays for. SaferICO pays nothing for this:
 * no server runs Slither, nothing is uploaded, and a Worker could not host it
 * anyway (it is Python, and it needs a Solidity compiler).
 *
 * WHAT "CONFIRMED" MEANS — AND WHAT IT DOES NOT
 * A SaferICO finding and a Slither finding are the same issue only when ALL of:
 *   1. they are in the same file,
 *   2. the Slither check is listed in SLITHER_CLASSES as describing that exact
 *      SAFE entry (an explicit table, never a fuzzy match on titles or SWC
 *      numbers — the SAFE database files several unrelated entries under one
 *      SWC, and "both mention SWC-115" would pair a tx.origin bug with an
 *      upgrade-timelock finding), and
 *   3. they point at the same place: the same function when SaferICO named one,
 *      the same lines (±3) when it stated a line, and only for a finding that
 *      describes the whole file (a pragma, cross-function reentrancy) is "same
 *      file" enough.
 * Anything else stays single-engine and is labelled that way. A pairing rule
 * that is generous makes "confirmed by two engines" a decoration, and the whole
 * value of the label is that it is not one.
 *
 * NEVER A SILENT SKIP
 * If Slither was asked for and could not run — not installed, the project does
 * not compile, an unsupported platform — the result says so in words, the
 * terminal says so, and the PR comment says so. "on" still lets the build
 * proceed on SaferICO alone; "require" stops it with exit 2. A second engine
 * that quietly did not run is worse than none: the report LOOKS cross-checked.
 *
 * ⚠️ THE BODY BETWEEN THE TWO MARKERS BELOW IS COPIED, BYTE FOR BYTE, INTO
 * upload/sfi-ci.mjs by scripts/slitherpkg.mjs, because that runner has to be a
 * single downloadable file. Edit it HERE, then `npm run generate`;
 * `npm run check:generated` fails the deploy if the two copies differ. The body
 * may only use fs, path, os, crypto and spawnSync, which both files import.
 */
import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import crypto from "node:crypto";
import { spawnSync } from "node:child_process";

/* ---- BEGIN PORTABLE SLITHER BODY ---- */

/* Slither's impact → the site severity scale. Slither has no "critical", and
   none is invented here: a second engine that upgrades severities would be
   overruling the first one with a guess. Optimization findings are gas advice,
   not security, and are excluded at the command line (--exclude-optimization). */
const SLITHER_SEV = { High: "high", Medium: "medium", Low: "low", Informational: "info", Optimization: "info" };

/* Which SAFE entries each Slither check describes. Written out by hand from the
   two catalogues (slither --list-detectors and the SAFE database), one row per
   check, and checked by scripts/slither.mjs: every id must exist in the SAFE
   database the engine actually loads. A check with no row is never paired. */
const SLITHER_CLASSES = {
  "reentrancy-eth":            ["SAFE-0001", "SAFE-0002", "SAFE-0004", "SAFE-0005", "SAFE-0147", "SAFE-0305"],
  "reentrancy-no-eth":         ["SAFE-0001", "SAFE-0002", "SAFE-0004", "SAFE-0147", "SAFE-0305"],
  "reentrancy-benign":         ["SAFE-0001", "SAFE-0002", "SAFE-0305"],
  "reentrancy-events":         ["SAFE-0001", "SAFE-0002", "SAFE-0305"],
  "reentrancy-unlimited-gas":  ["SAFE-0001", "SAFE-0002", "SAFE-0305"],
  "suicidal":                  ["SAFE-0116"],
  "arbitrary-send-eth":        ["SAFE-0006"],
  "controlled-delegatecall":   ["SAFE-0028", "SAFE-0117"],
  "delegatecall-loop":         ["SAFE-0302"],
  "msg-value-loop":            ["SAFE-0146"],
  "weak-prng":                 ["SAFE-0042", "SAFE-0043", "SAFE-0126"],
  "unchecked-transfer":        ["SAFE-0027", "SAFE-0051", "SAFE-0208"],
  "unchecked-lowlevel":        ["SAFE-0026", "SAFE-0131", "SAFE-0258"],
  "unchecked-send":            ["SAFE-0026", "SAFE-0310"],
  "unused-return":             ["SAFE-0027", "SAFE-0258"],
  "tx-origin":                 ["SAFE-0007"],
  "uninitialized-storage":     ["SAFE-0095", "SAFE-0142"],
  "shadowing-state":           ["SAFE-0257"],
  "shadowing-abstract":        ["SAFE-0257"],
  "shadowing-local":           ["SAFE-0257"],
  "incorrect-equality":        ["SAFE-0251", "SAFE-0309"],
  "locked-ether":              ["SAFE-0040", "SAFE-0301"],
  "encode-packed-collision":   ["SAFE-0048"],
  "divide-before-multiply":    ["SAFE-0017", "SAFE-0219"],
  "timestamp":                 ["SAFE-0065", "SAFE-0105", "SAFE-0309"],
  "calls-loop":                ["SAFE-0037", "SAFE-0124", "SAFE-0243"],
  "costly-loop":               ["SAFE-0038", "SAFE-0080"],
  "missing-zero-check":        ["SAFE-0072", "SAFE-0140"],
  "events-access":             ["SAFE-0075", "SAFE-0141"],
  "events-maths":              ["SAFE-0075", "SAFE-0141"],
  "solc-version":              ["SAFE-0079"],
  "deprecated-standards":      ["SAFE-0139"],
  "unprotected-upgrade":       ["SAFE-0008", "SAFE-0009", "SAFE-0035", "SAFE-0233"],
  "unused-state":              ["SAFE-0077"],
  "dead-code":                 ["SAFE-0077"],
  "return-bomb":               ["SAFE-0243"],
};

/* Readable names for the checks a reviewer meets most. Anything else is shown
   by its check id, which is what Slither's own documentation is indexed by. */
const SLITHER_TITLES = {
  "reentrancy-eth": "Reentrancy that can steal ETH",
  "reentrancy-no-eth": "Reentrancy (no ETH, state corruption)",
  "reentrancy-benign": "Benign reentrancy",
  "reentrancy-events": "Reentrancy reorders events",
  "reentrancy-unlimited-gas": "Reentrancy through send/transfer",
  "suicidal": "Anyone can selfdestruct the contract",
  "arbitrary-send-eth": "Sends ETH to an arbitrary destination",
  "arbitrary-send-erc20": "transferFrom with an arbitrary `from`",
  "arbitrary-send-erc20-permit": "transferFrom with an arbitrary `from` (permit)",
  "controlled-delegatecall": "delegatecall to a caller-controlled target",
  "unchecked-transfer": "Token transfer result not checked",
  "unchecked-lowlevel": "Low-level call result not checked",
  "unchecked-send": "send() result not checked",
  "unused-return": "Return value ignored",
  "tx-origin": "tx.origin used for authorization",
  "weak-prng": "Weak randomness",
  "timestamp": "Relies on block.timestamp",
  "locked-ether": "Contract can lock ether",
  "incorrect-equality": "Dangerous strict equality",
  "divide-before-multiply": "Division before multiplication",
  "missing-zero-check": "Missing zero-address check",
  "unprotected-upgrade": "Unprotected upgradeable contract",
  "uninitialized-storage": "Uninitialized storage pointer",
  "uninitialized-state": "Uninitialized state variable",
  "shadowing-state": "State variable shadowing",
  "calls-loop": "External calls inside a loop",
  "solc-version": "Compiler version with known issues",
  "pragma": "Different pragma directives in one project",
  "low-level-calls": "Low-level call",
  "encode-packed-collision": "abi.encodePacked hash collision",
  "msg-value-loop": "msg.value used inside a loop",
  "delegatecall-loop": "delegatecall inside a loop",
  "controlled-array-length": "Caller-controlled array length",
  "events-access": "No event on an access-control change",
  "events-maths": "No event on a parameter change",
  "assembly": "Inline assembly",
  "naming-convention": "Naming convention",
};

const SLITHER_FRAMEWORKS = [
  ["foundry", ["foundry.toml"]],
  ["hardhat", ["hardhat.config.js", "hardhat.config.ts", "hardhat.config.cjs", "hardhat.config.mjs"]],
  ["truffle", ["truffle-config.js", "truffle.js"]],
  ["brownie", ["brownie-config.yaml", "brownie-config.yml"]],
];

/* What each framework needs on the machine before Slither can compile it. Said
   up front, because "Slither failed" with a Python traceback is not something a
   developer can act on, and "add this one step" is. */
const SLITHER_FRAMEWORK_HINT = {
  foundry: "This is a Foundry project: Slither compiles it with `forge`. Add `uses: foundry-rs/foundry-toolchain@v1` (and `forge install` if you vendor libs) before this step.",
  hardhat: "This is a Hardhat project: Slither compiles it with `npx hardhat compile`. Run `npm ci` before this step.",
  truffle: "This is a Truffle project: Slither compiles it with `truffle compile`. Run `npm ci` before this step.",
  brownie: "This is a Brownie project: Slither compiles it with `brownie compile`.",
  files: "These are plain .sol files: Slither compiles each one with the solc version its pragma asks for. Imports must resolve from the file's own folder.",
};

const SLITHER_INSTALL_HINT = "pipx install slither-analyzer   (or: python3 -m pip install slither-analyzer)";

function slitherNow() { return Date.now(); }

/** "on" | "require" | "off" from whatever a workflow file or a flag handed us. */
function slitherMode(v) {
  const s = String(v == null ? "" : v).trim().toLowerCase();
  if (s === "" || s === "off" || s === "false" || s === "0" || s === "no" || s === "none") return "off";
  if (s === "require" || s === "required" || s === "strict") return "require";
  if (s === "on" || s === "true" || s === "1" || s === "yes" || s === "auto") return "on";
  return null;   // unrecognised — the caller refuses it rather than guessing
}

/** "add" (Slither-only findings join the gate) | "off" (report only). */
function slitherGateMode(v) {
  const s = String(v == null ? "" : v).trim().toLowerCase();
  if (s === "" || s === "add" || s === "on" || s === "true") return "add";
  if (s === "off" || s === "report" || s === "none" || s === "false") return "off";
  return null;
}

/** Run a command, never throw, always say what happened. */
function slitherExec(cmd, args, opts) {
  const o = opts || {};
  let r;
  try {
    r = spawnSync(cmd, args, {
      cwd: o.cwd || process.cwd(),
      env: o.env || process.env,
      encoding: "utf8",
      timeout: o.timeoutMs || 120000,
      maxBuffer: 64 * 1024 * 1024,
      windowsHide: true,
      shell: false,
    });
  } catch (e) {
    return { ok: false, status: null, stdout: "", stderr: String((e && e.message) || e), missing: false, timedOut: false };
  }
  const missing = !!(r.error && r.error.code === "ENOENT");
  const timedOut = !!(r.error && (r.error.code === "ETIMEDOUT" || r.signal === "SIGTERM"));
  return {
    ok: !r.error && r.status === 0,
    status: r.status,
    stdout: r.stdout || "",
    stderr: (r.stderr || "") + (r.error && !missing && !timedOut ? String(r.error.message || r.error) : ""),
    missing, timedOut,
  };
}

/** The last few meaningful lines of a tool's error output — enough to act on. */
function slitherTail(text, n) {
  const lines = String(text || "").split(/\r?\n/).map((l) => l.trimEnd())
    .filter((l) => l.trim() && !/^\s*(File "|Traceback|\^+$)/.test(l));
  return lines.slice(-(n || 4)).join("\n").slice(0, 900);
}

/** Is a working `slither` reachable through this path? */
function slitherProbe(bin, env) {
  const r = slitherExec(bin, ["--version"], { env, timeoutMs: 60000 });
  if (!r.ok) return null;
  const v = /(\d+\.\d+\.\d+)/.exec(r.stdout + " " + r.stderr);
  return { bin, version: v ? v[1] : "unknown" };
}

/* Where a just-installed `slither` lands, by installer. pipx uses PIPX_BIN_DIR
   when the runner sets one (GitHub's images do), else ~/.local/bin. */
function slitherCandidates(venvDir) {
  const home = os.homedir();
  const exe = process.platform === "win32" ? "slither.exe" : "slither";
  const list = ["slither"];
  if (process.env.PIPX_BIN_DIR) list.push(path.join(process.env.PIPX_BIN_DIR, exe));
  list.push(path.join(home, ".local", "bin", exe));
  if (venvDir) list.push(path.join(venvDir, process.platform === "win32" ? "Scripts" : "bin", exe));
  return list;
}

/**
 * Find Slither, installing it only where installing is ours to decide.
 *
 * ⚠️ INSTALL ONLY ON A THROWAWAY MACHINE. A CI runner is discarded after the
 * job, so putting a Python package on it is the job's business. A developer's
 * laptop is not: a scanner that quietly pip-installs things into somebody's
 * Python is behaving like the software it is meant to catch. So `install` is
 * true only when the caller knows it is in CI, and otherwise the answer is the
 * one command to run.
 */
function slitherEnsure({ install, tmp, log }) {
  const say = log || (() => {});
  for (const c of slitherCandidates(null)) {
    const p = slitherProbe(c);
    if (p) return { ...p, installedBy: null };
  }
  if (!install) {
    return { error: "Slither is not installed on this machine.", hint: "Install it with: " + SLITHER_INSTALL_HINT };
  }

  const tries = [];
  /* pipx first: GitHub's hosted images ship it, it isolates the install, and
     it works on the Ubuntu images where a bare `pip install` is refused as an
     "externally managed environment" (PEP 668). */
  say("installing Slither (pipx install slither-analyzer) …");
  const px = slitherExec("pipx", ["install", "slither-analyzer"], { timeoutMs: 8 * 60000 });
  tries.push(px.missing ? "pipx: not available" : px.ok ? "pipx: ok" : "pipx: " + slitherTail(px.stderr || px.stdout, 2));
  if (px.ok || /already (seems to be )?installed/i.test(px.stdout + px.stderr)) {
    for (const c of slitherCandidates(null)) {
      const p = slitherProbe(c);
      if (p) return { ...p, installedBy: "pipx" };
    }
  }

  /* A private virtualenv in the job's temp dir: needs nothing but python3, and
     touches nothing outside the temp dir. */
  const venv = path.join(tmp, "slither-venv");
  for (const py of process.platform === "win32" ? ["python", "py"] : ["python3", "python"]) {
    say("installing Slither into a private virtualenv (" + py + " -m venv) …");
    const mk = slitherExec(py, ["-m", "venv", venv], { timeoutMs: 3 * 60000 });
    if (mk.missing) { tries.push(py + ": not available"); continue; }
    if (!mk.ok) { tries.push(py + " -m venv: " + slitherTail(mk.stderr, 2)); continue; }
    const pip = path.join(venv, process.platform === "win32" ? "Scripts" : "bin", process.platform === "win32" ? "pip.exe" : "pip");
    const pi = slitherExec(pip, ["install", "--quiet", "--disable-pip-version-check", "slither-analyzer"], { timeoutMs: 8 * 60000 });
    if (!pi.ok) { tries.push("pip install: " + slitherTail(pi.stderr || pi.stdout, 2)); break; }
    for (const c of slitherCandidates(venv)) {
      const p = slitherProbe(c);
      if (p) return { ...p, installedBy: "venv" };
    }
    tries.push("venv: installed but slither did not start");
    break;
  }
  return {
    error: "Slither could not be installed on this runner.",
    hint: "Tried — " + tries.join(" · ") + ". Add a step before this one: " + SLITHER_INSTALL_HINT,
  };
}

/** Which framework owns this code? Walks up from the scan target to `stop`. */
function slitherFramework(target, stop) {
  let dir = path.resolve(target);
  const end = path.resolve(stop || target);
  for (let i = 0; i < 12; i++) {
    for (const [name, files] of SLITHER_FRAMEWORKS) {
      for (const f of files) if (fs.existsSync(path.join(dir, f))) return { name, root: dir };
    }
    if (dir === end) break;
    const up = path.dirname(dir);
    if (up === dir) break;
    if (path.relative(end, up).startsWith("..")) break;   // never leave the workspace
    dir = up;
  }
  return null;
}

/* ------------------------- solc, for plain .sol files -------------------------
 * A Foundry or Hardhat project brings its own compiler. A folder of plain .sol
 * files does not, and Slither cannot analyse what it cannot compile.
 *
 * solc-select is the usual answer and it is NOT used here, for a measured
 * reason: binaries.soliditylang.org answers Python's default User-Agent
 * ("Python-urllib/3.x") with HTTP 403 while serving the identical request to
 * any other agent (checked 2026-10-11), so `solc-select install` fails on
 * exactly the clean machine this has to work on. The compiler is fetched here
 * instead, from the same official list, and its sha-256 is checked against that
 * list before it is ever executed. */
function slitherSolcPlatform() {
  if (process.platform === "linux" && process.arch === "x64") return "linux-amd64";
  if (process.platform === "darwin") return "macosx-amd64";
  if (process.platform === "win32" && process.arch === "x64") return "windows-amd64";
  return null;
}

function slitherVer(s) {
  const m = /^(\d+)(?:\.(\d+))?(?:\.(\d+))?$/.exec(String(s).trim());
  return m ? { v: [Number(m[1]), Number(m[2] || 0), Number(m[3] || 0)], parts: [m[1], m[2], m[3]].filter((x) => x != null).length } : null;
}
function slitherCmp(a, b) { for (let i = 0; i < 3; i++) if (a[i] !== b[i]) return a[i] - b[i]; return 0; }

/** Does version `v` ([maj,min,patch]) satisfy a pragma range such as `^0.8.20`
 *  or `>=0.6.0 <0.9.0` or `0.8.24 || ^0.7.6`? Unknown syntax satisfies nothing. */
function slitherSatisfies(v, range) {
  return String(range).split("||").some((part) => {
    const toks = part.trim().replace(/(>=|<=|>|<|=|\^|~)\s+/g, "$1").split(/\s+/).filter(Boolean);
    if (!toks.length) return false;
    return toks.every((tok) => {
      const m = /^(>=|<=|>|<|=|\^|~)?v?(\d+(?:\.\d+){0,2})$/.exec(tok);
      if (!m) return false;
      const op = m[1] || "=";
      const b = slitherVer(m[2]);
      if (!b) return false;
      const c = slitherCmp(v, b.v);
      if (op === "=") {
        // "0.8" means any 0.8.x, the way a person writing it means it
        for (let i = 0; i < b.parts; i++) if (v[i] !== b.v[i]) return false;
        return true;
      }
      if (op === ">=") return c >= 0;
      if (op === ">") return c > 0;
      if (op === "<=") return c <= 0;
      if (op === "<") return c < 0;
      if (op === "^") {
        const up = b.v[0] > 0 ? [b.v[0] + 1, 0, 0] : b.v[1] > 0 ? [0, b.v[1] + 1, 0] : [0, 0, b.v[2] + 1];
        return c >= 0 && slitherCmp(v, up) < 0;
      }
      if (op === "~") return c >= 0 && slitherCmp(v, [b.v[0], b.v[1] + 1, 0]) < 0;
      return false;
    });
  });
}

/** Every `pragma solidity …` range a file and its relative imports declare. */
function slitherPragmas(file, seen, depth) {
  const visited = seen || new Set();
  const abs = path.resolve(file);
  if (visited.has(abs) || (depth || 0) > 8) return [];
  visited.add(abs);
  let src = "";
  try { src = fs.readFileSync(abs, "utf8"); } catch (e) { return []; }
  const clean = src.replace(/\/\*[\s\S]*?\*\//g, "").replace(/\/\/[^\n]*/g, "");
  const out = [];
  for (const m of clean.matchAll(/pragma\s+solidity\s+([^;]+);/g)) out.push(m[1].trim());
  for (const m of clean.matchAll(/import\s+(?:[^'";]*\bfrom\s+)?["']([^"']+)["']/g)) {
    if (/^\.\.?\//.test(m[1])) out.push(...slitherPragmas(path.join(path.dirname(abs), m[1]), visited, (depth || 0) + 1));
  }
  return out;
}

const slitherSolcLists = new Map();
async function slitherSolcList(platform) {
  if (slitherSolcLists.has(platform)) return slitherSolcLists.get(platform);
  const url = "https://binaries.soliditylang.org/" + platform + "/list.json";
  let last = "";
  for (let attempt = 1; attempt <= 3; attempt++) {
    try {
      const r = await fetch(url, { headers: { "User-Agent": "saferico-slither" }, signal: AbortSignal.timeout(20000) });
      if (r.ok) { const j = await r.json(); slitherSolcLists.set(platform, j); return j; }
      last = "HTTP " + r.status;
    } catch (e) { last = String((e && e.message) || e); }
    await new Promise((res) => setTimeout(res, attempt * 750));
  }
  throw new Error("could not read the solc release list (" + last + ")");
}

/** The newest official solc that satisfies every range, downloaded and verified. */
async function slitherSolcFor(ranges, { tmp, log }) {
  const platform = slitherSolcPlatform();
  if (!platform) throw new Error("no official solc build exists for " + process.platform + "/" + process.arch);
  const list = await slitherSolcList(platform);
  const releases = Object.keys(list.releases || {})
    .map((s) => ({ s, v: (slitherVer(s) || {}).v }))
    .filter((r) => r.v && ranges.every((rg) => slitherSatisfies(r.v, rg)))
    .sort((a, b) => slitherCmp(b.v, a.v));
  if (!releases.length) throw new Error("no released solc satisfies " + (ranges.join(" and ") || "this file's pragma"));
  const version = releases[0].s;
  const name = list.releases[version];
  const build = (list.builds || []).find((b) => b.path === name);
  if (!build || !/^0x[0-9a-f]{64}$/i.test(String(build.sha256 || ""))) {
    throw new Error("the solc list carries no sha-256 for " + version + " — refusing to run an unverified compiler");
  }
  const want = String(build.sha256).slice(2).toLowerCase();
  const dir = path.join(tmp, "solc");
  fs.mkdirSync(dir, { recursive: true });
  const bin = path.join(dir, name);
  const okOnDisk = () => {
    try { return crypto.createHash("sha256").update(fs.readFileSync(bin)).digest("hex") === want; } catch (e) { return false; }
  };
  if (!okOnDisk()) {
    (log || (() => {}))("downloading solc " + version + " …");
    const r = await fetch("https://binaries.soliditylang.org/" + platform + "/" + name,
      { headers: { "User-Agent": "saferico-slither" }, signal: AbortSignal.timeout(120000) });
    if (!r.ok) throw new Error("could not download solc " + version + " (HTTP " + r.status + ")");
    const buf = Buffer.from(await r.arrayBuffer());
    const got = crypto.createHash("sha256").update(buf).digest("hex");
    if (got !== want) throw new Error("solc " + version + " does not match its published sha-256 — refusing to run it");
    fs.writeFileSync(bin, buf, { mode: 0o755 });
  }
  return { version, bin };
}

/* --------------------------- reading Slither's JSON --------------------------- */
/* Slither's description leads with one sentence and then a list. A sentence
   ending in ":" ("2 different versions of Solidity are used:") is the header of
   that list, so the first item travels with it. */
function slitherFirstLine(s) {
  const lines = String(s || "").split(/\r?\n/).map((l) => l.trim().replace(/^-\s*/, "")).filter(Boolean);
  if (!lines.length) return "";
  return /:$/.test(lines[0]) && lines[1] ? lines[0] + " " + lines[1] : lines[0];
}

function slitherTitle(check) {
  if (SLITHER_TITLES[check]) return SLITHER_TITLES[check];
  const t = String(check || "finding").replace(/-/g, " ");
  return t.charAt(0).toUpperCase() + t.slice(1);
}

/* ⚠️ BOTH SIDES THROUGH realpath. On macOS the temp dir is /var/… and its real
   name is /private/var/…; crytic-compile reports the real one. Comparing a
   resolved path with an unresolved one makes every finding look like it is in
   some other folder — every Slither result dropped as "not a file we read",
   and the run reports a clean second opinion. */
function slitherReal(p) {
  /* A path that does not exist (yet, or any more) still has to resolve the
     same way as its siblings that do — so the nearest existing ancestor is
     resolved and the rest re-attached. Resolving only the paths that exist
     reintroduces the /var vs /private/var split for the ones that do not. */
  let cur = path.resolve(p);
  const rest = [];
  for (let i = 0; i < 64; i++) {
    try { return path.join(fs.realpathSync(cur), ...rest.reverse()); }
    catch (e) {
      const up = path.dirname(cur);
      if (up === cur) break;
      rest.push(path.basename(cur));
      cur = up;
    }
  }
  return path.resolve(p);
}
function slitherRel(root, abs) {
  return path.relative(slitherReal(root), slitherReal(abs)).split(path.sep).join("/");
}

/**
 * Slither's JSON → findings in the same shape as SaferICO's, with paths made
 * relative to `root` (the directory the SaferICO scan used), so the two lists
 * can be compared and printed side by side.
 */
function slitherNormalize(json, cwd, root) {
  const out = [];
  const dets = json && json.results && Array.isArray(json.results.detectors) ? json.results.detectors : [];
  for (const d of dets) {
    if (!d || typeof d.check !== "string") continue;
    const els = Array.isArray(d.elements) ? d.elements : [];
    const prim = els.find((e) => e && e.source_mapping && Array.isArray(e.source_mapping.lines) && e.source_mapping.lines.length) || els[0] || {};
    const sm = prim.source_mapping || {};
    const abs = sm.filename_absolute ? path.resolve(sm.filename_absolute)
      : sm.filename_relative ? path.resolve(cwd, sm.filename_relative) : null;
    const lines = Array.isArray(sm.lines) ? sm.lines.filter((n) => Number.isInteger(n) && n > 0) : [];
    let fn = null;
    for (const e of els) {
      if (e && e.type === "function" && e.name) { fn = e.name; break; }
      const p = e && e.type_specific_fields && e.type_specific_fields.parent;
      if (p && p.type === "function" && p.name) { fn = p.name; break; }
    }
    out.push({
      engine: "slither",
      id: d.check, check: d.check,
      sev: SLITHER_SEV[d.impact] || "info",
      impact: d.impact || null, confidence: d.confidence || null,
      title: slitherTitle(d.check),
      detail: slitherFirstLine(d.description).slice(0, 400),
      file: abs ? slitherRel(root, abs) : null,
      line: lines.length ? lines[0] : 1,
      lines: lines.length ? [Math.min(...lines), Math.max(...lines)] : null,
      fn,
      dependency: !!sm.is_dependency,
    });
  }
  return out;
}

/* ----------------------------------- run ----------------------------------- */
const SLITHER_BASE_ARGS = ["--exclude-optimization", "--exclude-dependencies", "--disable-color"];
const SLITHER_MAX_PLAIN_FILES = 40;

/**
 * Run Slither over the code a SaferICO scan just read.
 *
 * @param o.root      the directory the SaferICO scan used (paths are relative to it)
 * @param o.files     the absolute .sol paths that scan READ — Slither findings
 *                    anywhere else are dropped, so an `exclude` applies to both
 *                    engines and a vendored library cannot flood the report
 * @param o.workspace the outermost folder a framework config may live in
 * @param o.install   may this process install Slither? (CI only — see above)
 * @returns {{ ran, version, mode, findings, errors, dropped, installedBy, durationMs, error?, hint? }}
 */
async function slitherRun(o) {
  const t0 = slitherNow();
  const log = o.log || (() => {});
  const tmp = fs.mkdtempSync(path.join(o.tmp || os.tmpdir(), "saferico-slither-"));
  const base = { ran: false, version: null, mode: null, findings: [], errors: [], dropped: 0, installedBy: null, durationMs: 0 };
  const done = (x) => {
    /* The virtualenv (if one was made) lives in here too, and is only needed
       for this run. A temp dir is not worth failing a scan over. */
    try { fs.rmSync(tmp, { recursive: true, force: true }); } catch (e) { /* ignore */ }
    return { ...base, ...x, durationMs: slitherNow() - t0 };
  };

  const found = slitherEnsure({ install: !!o.install, tmp, log });
  if (found.error) return done({ error: found.error, hint: found.hint });
  base.version = found.version;
  base.installedBy = found.installedBy;

  const read = new Set((o.files || []).map((f) => slitherRel(o.root, f)));
  const budget = Math.max(30000, Number(o.timeoutMs) || 10 * 60000);
  const fw = slitherFramework(o.root, o.workspace || o.root);
  const all = [];

  const runOne = (target, cwd, extra) => {
    const out = path.join(tmp, "out-" + crypto.randomBytes(6).toString("hex") + ".json");
    const left = budget - (slitherNow() - t0);
    if (left < 5000) return { error: "time budget spent" };
    const r = slitherExec(found.bin, [target, "--json", out, ...SLITHER_BASE_ARGS, ...(extra || [])], { cwd, timeoutMs: left });
    let json = null;
    try { json = JSON.parse(fs.readFileSync(out, "utf8")); } catch (e) { json = null; }
    if (json && json.success) return { json };
    if (r.timedOut) return { error: "timed out after " + Math.round(left / 1000) + "s" };
    const why = (json && json.error) || slitherTail(r.stderr || r.stdout, 4) || ("exit " + r.status);
    return { error: String(why).slice(0, 900) };
  };

  if (fw) {
    base.mode = fw.name;
    log("Slither " + found.version + " · " + fw.name + " project at " + (path.relative(process.cwd(), fw.root) || "."));
    const r = runOne(".", fw.root);
    if (r.error) return done({ error: "Slither could not analyse this " + fw.name + " project: " + r.error, hint: SLITHER_FRAMEWORK_HINT[fw.name] });
    all.push(...slitherNormalize(r.json, fw.root, o.root));
  } else {
    base.mode = "files";
    const files = (o.files || []).slice(0, SLITHER_MAX_PLAIN_FILES);
    if ((o.files || []).length > SLITHER_MAX_PLAIN_FILES) {
      base.errors.push("Slither read the first " + SLITHER_MAX_PLAIN_FILES + " of " + o.files.length +
        " files — a framework config (foundry.toml / hardhat.config.*) lets it compile the whole project in one pass.");
    }
    log("Slither " + found.version + " · " + files.length + " plain .sol file(s)");
    let okCount = 0;
    for (const f of files) {
      const rel = path.relative(o.root, f).split(path.sep).join("/");
      const ranges = slitherPragmas(f);
      let solc;
      try { solc = await slitherSolcFor(ranges, { tmp: o.solcCache || tmp, log }); }
      catch (e) { base.errors.push(rel + ": " + String((e && e.message) || e)); continue; }
      const r = runOne(path.relative(path.dirname(f), f) || path.basename(f), path.dirname(f), ["--solc", solc.bin]);
      if (r.error) { base.errors.push(rel + ": " + r.error); continue; }
      okCount++;
      all.push(...slitherNormalize(r.json, path.dirname(f), o.root));
    }
    if (!okCount) {
      return done({ error: "Slither could not compile any of the files.", hint: SLITHER_FRAMEWORK_HINT.files,
        errors: base.errors });
    }
  }

  /* One issue reached from two compile targets (a file imported by two others)
     is one issue. And a finding in a file the SaferICO scan did not read — a
     vendored library, a test, something the user excluded — is not part of this
     report: both engines answer about the same set of files or the comparison
     means nothing. */
  const seen = new Set();
  const kept = [];
  for (const f of all) {
    if (!f.file || !read.has(f.file) || f.dependency) { base.dropped++; continue; }
    const k = [f.check, f.file, f.line, f.fn || "", f.detail].join("|");
    if (seen.has(k)) continue;
    seen.add(k);
    kept.push(f);
  }
  const rank = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  kept.sort((a, b) => (rank[a.sev] - rank[b.sev]) || a.file.localeCompare(b.file) || a.line - b.line);
  return done({ ran: true, findings: kept });
}

/* -------------------------------- consensus -------------------------------- */
function slitherLocated(s) {
  if (s.fn) return "fn";
  if (/\bline\s+\d+\b/i.test(String(s.detail || ""))) return "line";
  return null;
}

/**
 * Pair SaferICO findings with Slither findings that describe the same issue in
 * the same place. Mutates neither list; returns the pairing.
 * @returns {{ pairs: Array<[number, number]>, saferico: Set<number>, slither: Set<number> }}
 */
function slitherConsensus(safericoFindings, slitherFindings) {
  const pairs = [];
  const sHit = new Set(), tHit = new Set();
  (safericoFindings || []).forEach((s, i) => {
    const how = slitherLocated(s);
    (slitherFindings || []).forEach((t, j) => {
      if (!t || !s || t.file !== s.file) return;
      const ids = SLITHER_CLASSES[t.check];
      if (!ids || !ids.includes(s.id)) return;
      let near;
      const lo = t.lines ? t.lines[0] : t.line, hi = t.lines ? t.lines[1] : t.line;
      if (how === "fn") near = t.fn ? t.fn === s.fn : (s.line >= lo - 3 && s.line <= hi + 3);
      else if (how === "line") near = s.line >= lo - 3 && s.line <= hi + 3;
      else near = true;   // a whole-file finding: same file + same class is the claim
      if (!near) return;
      pairs.push([i, j]);
      sHit.add(i); tHit.add(j);
    });
  });
  return { pairs, saferico: sHit, slither: tHit };
}

/**
 * Annotate both lists with who agreed, and the counts the gate should see.
 * `gateMode` "add" lets a Slither-only finding fail the build at its own
 * severity; "off" keeps Slither advisory. A confirmed pair is counted ONCE, at
 * SaferICO's severity — the second engine confirms an issue, it does not add one.
 */
function slitherMerge(saferico, slither, gateMode) {
  const sf = (saferico.findings || []).map((f) => ({ ...f, confirmedBy: [] }));
  const tf = (slither.findings || []).map((f) => ({ ...f, confirmedBy: [] }));
  const c = slitherConsensus(sf, tf);
  for (const [i, j] of c.pairs) {
    if (!sf[i].confirmedBy.includes("slither")) sf[i].confirmedBy.push("slither");
    if (!tf[j].confirmedBy.includes("saferico")) tf[j].confirmedBy.push("saferico");
    sf[i].slitherChecks = [...new Set([...(sf[i].slitherChecks || []), tf[j].check])];
    tf[j].safericoIds = [...new Set([...(tf[j].safericoIds || []), sf[i].id])];
  }
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const k of Object.keys(counts)) counts[k] = Number((saferico.counts || {})[k]) || 0;
  const slitherOnly = tf.filter((f) => !f.confirmedBy.length);
  if (gateMode !== "off") for (const f of slitherOnly) counts[f.sev] = (counts[f.sev] || 0) + 1;
  return {
    findings: sf, slitherFindings: tf, slitherOnly,
    confirmed: c.saferico.size, confirmedSlither: c.slither.size,
    counts,
  };
}

/* ---- END PORTABLE SLITHER BODY ---- */

export {
  SLITHER_SEV, SLITHER_CLASSES, SLITHER_TITLES, SLITHER_INSTALL_HINT, SLITHER_FRAMEWORK_HINT,
  slitherMode, slitherGateMode, slitherRun, slitherNormalize, slitherConsensus, slitherMerge,
  slitherSatisfies, slitherPragmas, slitherFramework, slitherTitle,
};

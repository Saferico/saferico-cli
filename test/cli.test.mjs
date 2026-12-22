/**
 * The command line end to end, offline: a fake engine served from 127.0.0.1
 * goes through the real download, hash check and sandbox (see
 * helpers/fake-engine.mjs).
 */
import test, { before, after } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync, spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import { startFakeOrigin } from "./helpers/fake-engine.mjs";

const BIN = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "bin", "saferico.mjs");
let origin, close;
before(async () => { ({ origin, close } = await startFakeOrigin()); });
after(async () => { await close(); });

/* Asynchronous on purpose: the fake origin lives in THIS process, and a
   synchronous spawn would block the very event loop that has to answer the
   child's download — a deadlock that looks like a slow network. */
const cli = (args, cwd) => new Promise((resolve) => {
  const p = spawn(process.execPath, [BIN, ...args], { cwd, env: { ...process.env, SAFERICO_ORIGIN: origin, NO_COLOR: "1", CI: "" } });
  let out = "", err = "";
  p.stdout.on("data", (d) => (out += d));
  p.stderr.on("data", (d) => (err += d));
  p.on("close", (code) => resolve({ code, out, err }));
});
const json = async (args, cwd) => { const r = await cli([...args, "--json", "--quiet"], cwd); return { ...r, r: JSON.parse(r.out || "null") }; };

function project() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "sfi-cli-"));
  fs.writeFileSync(path.join(dir, "IToken.sol"), "pragma solidity ^0.8.20;\ninterface IToken { function mint(address to, uint256 a) external; }\n");
  fs.writeFileSync(path.join(dir, "Pay.sol"), [
    "pragma solidity ^0.8.20;",
    "contract Pay {",
    "  mapping(address => uint256) owed;",
    "  function pay(address payable who) external {",
    "    who.call{value: owed[who]}(\"\");",
    "    owed[who] = 0;",
    "  }",
    "}",
    "",
  ].join("\n"));
  return dir;
}

test("precision pass and local detector: the interface's mint goes, the unchecked call is found", async () => {
  const dir = project();
  const { code, r } = await json(["scan", ".", "--fail-on", "high"], dir);
  assert.equal(code, 1);
  const ids = r.findings.map((f) => `${f.id}:${f.file}`).sort();
  assert.ok(ids.includes("SAFE-0026:Pay.sol"), "local detector found the ignored call");
  assert.ok(!ids.includes("SAFE-0006:IToken.sol"), "an interface declaration is not a missing access check");
  assert.ok(r.precision.dropped.some((d) => d.id === "SAFE-0006" && d.rule === "bodiless"));
  assert.ok(r.precision.dropped.some((d) => d.id === "SAFE-0067"), "no rewards in these files");
});

test("--raw is the engine alone", async () => {
  const { r } = await json(["scan", ".", "--raw", "--fail-on", "none"], project());
  assert.equal(r.precision.applied, false);
  assert.ok(r.findings.some((f) => f.id === "SAFE-0006" && f.file === "IToken.sol"));
  assert.ok(!r.findings.some((f) => f.source === "saferico-cli"));
});

test("inline suppression takes a finding out of the gate and keeps it on the record", async () => {
  const dir = project();
  const p = path.join(dir, "Pay.sol");
  fs.writeFileSync(p, fs.readFileSync(p, "utf8").replace("    who.call", "    // saferico-disable-next-line SAFE-0026 SAFE-0001 SAFE-0006 -- test fixture\n    who.call")
    .replace("  function pay", "  // saferico-disable-next-line -- test fixture\n  function pay"));
  const { code, r } = await json(["scan", ".", "--fail-on", "high"], dir);
  assert.equal(code, 0, JSON.stringify(r.findings));
  assert.ok(r.suppressed.length >= 2);
  assert.ok(r.suppressed.every((f) => f.suppressed.reason === "test fixture"));
  const off = await json(["scan", ".", "--fail-on", "high", "--no-ignore"], dir);
  assert.equal(off.code, 1, "--no-ignore brings them back");
});

test("--write-baseline, then only new findings fail the gate", async () => {
  const dir = project();
  assert.equal((await cli(["scan", ".", "--write-baseline", "--quiet"], dir)).code, 0);
  assert.ok(fs.existsSync(path.join(dir, ".saferico-baseline.json")));
  assert.equal((await cli(["scan", ".", "--fail-on", "high", "--quiet"], dir)).code, 0);
  fs.writeFileSync(path.join(dir, "New.sol"), "pragma solidity ^0.8.20;\ncontract N { function pay(address t) external { t.call(\"\"); } }\n");
  const { code, r } = await json(["scan", ".", "--fail-on", "high"], dir);
  assert.equal(code, 1);
  assert.ok(r.findings.every((f) => f.file === "New.sol"));
});

test("--only-detectors and --exclude-detectors", async () => {
  const dir = project();
  const only = (await json(["scan", ".", "--only-detectors", "SAFE-0026", "--fail-on", "none"], dir)).r;
  assert.deepEqual([...new Set(only.findings.map((f) => f.id))], ["SAFE-0026"]);
  const ex = (await json(["scan", ".", "--exclude-detectors", "safe-0026", "--fail-on", "none"], dir)).r;
  assert.ok(!ex.findings.some((f) => f.id === "SAFE-0026"));
  assert.equal((await cli(["scan", ".", "--only-detectors", "nope"], dir)).code, 2);
});

test("--min-severity hides from view, never from the gate", async () => {
  const { code, r } = await json(["scan", ".", "--min-severity", "critical", "--fail-on", "high"], project());
  assert.equal(code, 1);
  assert.ok(r.findings.every((f) => f.sev === "critical"));
  assert.ok(r.hiddenBelow.count >= 1);
});

test("--diff reports only changed files and refuses refs that look like options", async () => {
  const dir = project();
  const git = (...a) => execFileSync("git", ["-C", dir, ...a], { stdio: "ignore" });
  git("init", "-q"); git("-c", "user.email=t@t", "-c", "user.name=t", "add", ".");
  git("-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qm", "base");
  fs.writeFileSync(path.join(dir, "Late.sol"), "pragma solidity ^0.8.20;\ncontract L { function pay(address t) external { t.call(\"\"); } }\n");
  git("add", "Late.sol");
  const { r } = await json(["scan", ".", "--diff", "HEAD", "--fail-on", "none"], dir);
  assert.deepEqual([...new Set(r.findings.map((f) => f.file))], ["Late.sol"]);
  assert.equal(r.diff.changedSolidity, 1);
  const bad = await cli(["scan", ".", "--diff", "--output=/tmp/x"], dir);
  assert.equal(bad.code, 2);
  const bad2 = await cli(["scan", ".", "--diff", "a;rm -rf /"], dir);
  assert.equal(bad2.code, 2);
});

test("--format github and --markdown", async () => {
  const dir = project();
  const gh = await cli(["scan", ".", "--format", "github", "--fail-on", "none", "--quiet"], dir);
  assert.match(gh.out, /^::error file=Pay\.sol,line=\d+,title=SAFE-0026/m);
  await cli(["scan", ".", "--markdown", "r.md", "--fail-on", "none", "--quiet"], dir);
  const md = fs.readFileSync(path.join(dir, "r.md"), "utf8");
  assert.match(md, /^# SaferICO scan/);
  assert.match(md, /Removed by the precision pass/);
});

test("detectors lists the database; init writes a config once", async () => {
  const dir = project();
  const d = await cli(["detectors", "--json"], dir);
  const list = JSON.parse(d.out);
  assert.ok(list.classes.some((c) => c.id === "SAFE-0026" && c.local));
  assert.equal((await cli(["init"], dir)).code, 0);
  assert.ok(fs.existsSync(path.join(dir, "saferico.json")));
  assert.equal((await cli(["init"], dir)).code, 2, "never overwrites");
});

test("an empty directory still produces valid JSON and passes", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "sfi-empty-"));
  const { code, r } = await json(["scan", "."], dir);
  assert.equal(code, 0);
  assert.equal(r.files, 0);
});

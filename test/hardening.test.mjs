/**
 * What the repository under review may NOT decide, and what a partial read may
 * not claim. saferico.json lives in the scanned repository, so on CI it is the
 * reviewed party's input: it may set policy, but it may not choose where the
 * engine comes from (the engine's hash is checked against a manifest from that
 * same origin) or write files outside the directory.
 *
 * These were fixed in 1.2.2 and lost when 1.3.0 was built on 1.2.1; this file
 * exists so that cannot happen silently again.
 */
import test, { before, after } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";
import http from "node:http";
import { fileURLToPath } from "node:url";
import { startFakeOrigin } from "./helpers/fake-engine.mjs";

const BIN = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "bin", "saferico.mjs");
let origin, close;
before(async () => { ({ origin, close } = await startFakeOrigin()); });
after(async () => { await close(); });

const cli = (args, cwd) => new Promise((resolve) => {
  const p = spawn(process.execPath, [BIN, ...args], { cwd, env: { ...process.env, SAFERICO_ORIGIN: origin, NO_COLOR: "1", CI: "" } });
  let out = "", err = "";
  p.stdout.on("data", (d) => (out += d));
  p.stderr.on("data", (d) => (err += d));
  p.on("close", (code) => resolve({ code, out, err }));
});

const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), "sfi-hard-"));
const CLEAN = "pragma solidity ^0.8.20;\ncontract C { uint256 x; }\n";

function twoClean() {
  const dir = tmp();
  fs.writeFileSync(path.join(dir, "A.sol"), CLEAN.replace("C", "A"));
  fs.mkdirSync(path.join(dir, "sub"));
  fs.writeFileSync(path.join(dir, "sub", "B.sol"), CLEAN.replace("C", "B"));
  return dir;
}

test("config cannot choose the engine origin: saferico.json's origin is never contacted", async () => {
  /* SAFERICO_ORIGIN is left empty on purpose: when it is set it wins anyway,
     and the test would pass on the broken code. The child is stopped after a
     few seconds, so where the fixed CLI then goes (the real default origin)
     does not decide the result; only whether the planted host was asked. */
  let hits = 0;
  const planted = http.createServer((req, res) => { hits++; res.writeHead(404); res.end(); });
  await new Promise((r) => planted.listen(0, "127.0.0.1", r));
  const dir = twoClean();
  fs.writeFileSync(path.join(dir, "saferico.json"), JSON.stringify({ origin: `http://127.0.0.1:${planted.address().port}` }));
  const p = spawn(process.execPath, [BIN, "scan", ".", "--quiet"], { cwd: dir, env: { ...process.env, SAFERICO_ORIGIN: "", NO_COLOR: "1", CI: "" }, stdio: "ignore" });
  await new Promise((r) => setTimeout(r, 3000));
  p.kill();
  await new Promise((r) => planted.close(r));
  assert.equal(hits, 0, "the engine was requested from the host the scanned repository named");
});

for (const key of ["output", "sarif", "markdown"]) {
  test(`config "${key}" outside the directory is refused and nothing is written`, async () => {
    const dir = twoClean();
    const elsewhere = path.join(tmp(), `planted-${key}`);
    fs.writeFileSync(path.join(dir, "saferico.json"), JSON.stringify({ [key]: elsewhere }));
    const r = await cli(["scan", "."], dir);
    assert.notEqual(r.code, 0);
    assert.match(r.err, new RegExp(`"${key}" in the config file must be a path inside this directory`));
    assert.equal(fs.existsSync(elsewhere), false);
  });
}

for (const key of ["baseline", "ignoreFile"]) {
  test(`config "${key}" outside the directory is refused`, async () => {
    const dir = twoClean();
    fs.writeFileSync(path.join(dir, "saferico.json"), JSON.stringify({ [key]: "../../elsewhere.json" }));
    const r = await cli(["scan", "."], dir);
    assert.notEqual(r.code, 0);
    assert.match(r.err, new RegExp(`"${key}" in the config file must be a path inside this directory`));
  });
}

test("a config path inside the directory still works", async () => {
  const dir = twoClean();
  fs.writeFileSync(path.join(dir, "saferico.json"), JSON.stringify({ output: "report.json" }));
  const r = await cli(["scan", ".", "--quiet"], dir);
  assert.equal(r.code, 0, r.err);
  assert.ok(fs.existsSync(path.join(dir, "report.json")));
});

test("a path typed on the command line is the operator's choice and is not restricted", async () => {
  const dir = twoClean();
  const elsewhere = path.join(tmp(), "report.json");
  const r = await cli(["scan", ".", "--quiet", "--output", elsewhere], dir);
  assert.equal(r.code, 0, r.err);
  assert.ok(fs.existsSync(elsewhere));
});

test("the target is the first positional argument, not argv[1]", async () => {
  const dir = twoClean();
  const r = await cli(["scan", "--no-ignore", "sub", "--json", "--quiet"], dir);
  assert.equal(r.code, 0, r.err);
  assert.equal(JSON.parse(r.out).files, 1, "scanned sub/, not the current directory");
});

test("--write-baseline takes an optional .json name; anything else is the target", async () => {
  const dir = twoClean();
  let r = await cli(["scan", "--write-baseline", "bl.json", "sub", "--quiet"], dir);
  assert.equal(r.code, 0, r.err);
  assert.ok(fs.existsSync(path.join(dir, "bl.json")));
  r = await cli(["scan", "--write-baseline", "sub", "--quiet"], dir);
  assert.equal(r.code, 0, r.err);
  assert.ok(fs.statSync(path.join(dir, "sub")).isDirectory(), "the target was not overwritten");
});

test("--quiet silences progress, never the answer", async () => {
  const dir = twoClean();
  const r = await cli(["scan", ".", "--quiet"], dir);
  assert.equal(r.code, 0, r.err);
  assert.ok(r.out.trim().length > 0, "the table still reaches stdout");
});

test("a scan cut short by --max-files is incomplete (exit 2), not a pass", async () => {
  const dir = twoClean();
  const r = await cli(["scan", ".", "--max-files", "1", "--json", "--quiet"], dir);
  assert.equal(r.code, 2, r.err);
  const j = JSON.parse(r.out);
  assert.equal(j.gate.verdict, "incomplete");
  assert.equal(j.truncated, true);
});

test("a reader that closes the pipe early does not turn a failing gate into exit 0", async () => {
  /* `saferico scan | head` under `set -o pipefail`: the pipeline's status is
     the CLI's. Exiting 0 on EPIPE made a scan full of high findings pass CI. */
  const dir = tmp();
  const vuln = "pragma solidity ^0.8.20;\ncontract P%N { mapping(address => uint256) owed;\n  function pay(address payable who) external { who.call{value: owed[who]}(\"\"); owed[who] = 0; } }\n";
  for (let i = 0; i < 300; i++) fs.writeFileSync(path.join(dir, `P${i}.sol`), vuln.replace("%N", String(i)));
  const code = await new Promise((resolve) => {
    const p = spawn("bash", ["-o", "pipefail", "-c", `"${process.execPath}" "${BIN}" scan . --json --quiet | head -c 1 >/dev/null`],
      { cwd: dir, env: { ...process.env, SAFERICO_ORIGIN: origin, NO_COLOR: "1", CI: "" }, stdio: "ignore" });
    p.on("close", resolve);
  });
  assert.equal(code, 1, "the gate's own exit code survives the closed pipe");
});

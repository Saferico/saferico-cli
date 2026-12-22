/**
 * Local detectors: the plain example of each bug is caught, and the code that
 * handles it correctly is not flagged.
 */
import test from "node:test";
import assert from "node:assert/strict";
import { localFindings } from "../lib/local.mjs";
import { analyzeSource } from "../lib/scan.mjs";
import { parse, strip, statements } from "../lib/solidity.mjs";

const ids = (src) => localFindings(src).map((f) => `${f.id}:${f.fn}`);

test("SAFE-0026: a discarded .call result is caught", () => {
  const src = `contract P { mapping(address=>uint) owed;
  function pay(address payable who) external { who.call{value: owed[who]}(""); owed[who] = 0; } }`;
  assert.deepEqual(ids(src), ["SAFE-0026:pay"]);
});

test("SAFE-0026: a captured flag that is never read is caught", () => {
  const src = `contract P { function pay(address t) external { (bool ok, ) = t.call(""); } }`;
  assert.deepEqual(ids(src), ["SAFE-0026:pay"]);
});

test("SAFE-0026: a success flag that is not even captured is caught", () => {
  const src = `contract P { function pay(address t) external { (, bytes memory r) = t.call(""); r; } }`;
  assert.deepEqual(ids(src), ["SAFE-0026:pay"]);
});

test("SAFE-0026: checked results are not flagged", () => {
  const src = `contract P {
  function a(address t) external { (bool ok, ) = t.call(""); require(ok, "x"); }
  function b(address t) external { (bool ok, ) = t.call(""); if (!ok) revert(); }
  function c(address payable t) external { require(t.send(1)); }
  function d(address t) external returns (bool) { (bool ok, ) = t.call(""); return ok; }
  function e(address t) external { assembly { let r := call(gas(), t, 0, 0, 0, 0, 0) } } }`;
  assert.deepEqual(ids(src), []);
});

test("SAFE-0017: division before multiplication, in one expression and through a local", () => {
  const src = `contract F {
  function fee(uint a) public pure returns (uint) { return (a / 10000) * 30; }
  function fee2(uint a) public pure returns (uint) { uint q = a / 100; return q * 3; }
  function good(uint a) public pure returns (uint) { return a * 30 / 10000; } }`;
  assert.deepEqual(ids(src), ["SAFE-0017:fee", "SAFE-0017:fee2"]);
});

test("SAFE-0068: paying the caller's balance without ever debiting it", () => {
  const src = `contract W { mapping(address=>uint) balances;
  function refund() public { msg.sender.transfer(balances[msg.sender]); }
  function withdraw() public { uint a = balances[msg.sender]; balances[msg.sender] = 0; msg.sender.transfer(a); } }`;
  assert.deepEqual(ids(src), ["SAFE-0068:refund"]);
});

test("local findings are not duplicated when the engine already reported the same root cause", () => {
  const src = `contract P { function pay(address t) external { t.call(""); } }`;
  const engine = { analyze: () => ({ findings: [{ id: "SAFE-0131", sev: "high", title: "x", fn: "pay" }] }) };
  const r = analyzeSource(engine, src, "p.sol");
  assert.deepEqual(r.findings.map((f) => f.id), ["SAFE-0131"]);
  const empty = { analyze: () => ({ findings: [] }) };
  const r2 = analyzeSource(empty, src, "p.sol");
  assert.deepEqual(r2.findings.map((f) => `${f.id}:${f.source}`), ["SAFE-0026:saferico-cli"]);
});

test("--raw gives the engine's answer, untouched", () => {
  const src = `interface I { function mint(address,uint) external; } contract P { function pay(address t) external { t.call(""); } }`;
  const engine = { analyze: () => ({ findings: [{ id: "SAFE-0006", sev: "critical", title: "x", fn: "mint" }] }) };
  const r = analyzeSource(engine, src, "p.sol", { raw: true });
  assert.deepEqual(r.findings.map((f) => f.id), ["SAFE-0006"]);
  assert.equal(r.precision, undefined);
});

test("strip keeps offsets and lines; comments and strings cannot fake code", () => {
  const src = `contract A { // function evil() external {}\n string s = "function x() {}"; }`;
  const c = strip(src);
  assert.equal(c.length, src.length);
  assert.equal(c.split("\n").length, src.split("\n").length);
  assert.equal(parse(src).functions.length, 0);
});

test("statements are not split by call options", () => {
  const p = parse(`contract A { function f(address t) external { t.call{value: 1, gas: 5000}(""); uint x = 1; } }`);
  const st = statements(p.functions[0]).map((s) => s.text.trim());
  assert.deepEqual(st, [`t.call{value: 1, gas: 5000}("")`, "uint x = 1"]);
});

test("parse reads visibility, modifiers, units and state variables", () => {
  const p = parse(`library L { function f() internal {} }
abstract contract A is B, C { mapping(address => uint) public bal; uint256 constant K = 1; address owner;
  function g(uint a) external payable onlyOwner nonReentrant returns (uint) { return a; } }`);
  assert.deepEqual(p.units.map((u) => `${u.kind}:${u.name}`), ["library:L", "abstract:A"]);
  assert.deepEqual(p.units[1].parents, ["B", "C"]);
  const g = p.functions.find((f) => f.name === "g");
  assert.equal(g.visibility, "external");
  assert.equal(g.mutability, "payable");
  assert.deepEqual(g.modifiers, ["onlyOwner", "nonReentrant"]);
  assert.deepEqual(p.stateVars.map((v) => v.name), ["bal", "owner"]);
});

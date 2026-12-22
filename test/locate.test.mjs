/**
 * lib/locate.mjs: every instance on its own line, and silence on the guarded
 * version of each one. attachLocations: instances join the finding of their
 * class, or become a finding that still goes through the precision pass.
 */
import test from "node:test";
import assert from "node:assert/strict";
import { parse } from "../lib/solidity.mjs";
import { locate } from "../lib/locate.mjs";
import { attachLocations } from "../lib/scan.mjs";
import { toSarif, githubAnnotations } from "../lib/report.mjs";

const at = (src, cls) => locate(parse(src)).filter((x) => x.cls === cls).map((x) => `${x.fn}:${x.line}`);
const c05 = (body) => `pragma solidity ^0.5.0;\ncontract C {\n${body}\n}\n`;

test("reentrancy: a call that pays before it writes, each on its line; send() is the stipend class", () => {
  const src = c05(`  mapping(address => uint) bal;
  address payable last; uint pot;
  function a() public { (bool ok,) = msg.sender.call.value(bal[msg.sender])(""); require(ok); bal[msg.sender] = 0; }
  function b() public { if (!last.send(pot)) revert(); last = msg.sender; }
  function c() public { bal[msg.sender] = 0; (bool ok,) = msg.sender.call.value(1)(""); require(ok); }`);
  assert.deepEqual(at(src, "reentrancy"), ["a:5"]);
  assert.deepEqual(at(src, "reentrancy-stipend"), ["b:6"]);
});

test("reentrancy: a nonReentrant function is not located", () => {
  const src = c05(`  mapping(address => uint) bal;
  modifier nonReentrant() { _; }
  function a() public nonReentrant { (bool ok,) = msg.sender.call.value(bal[msg.sender])(""); require(ok); bal[msg.sender] = 0; }`);
  assert.deepEqual(at(src, "reentrancy"), []);
});

test("unhandled: a bare send, an unread result, an empty branch, an always-true condition", () => {
  const src = c05(`  function a(address payable d) public { d.send(1); }
  function b(address payable d) public { (bool ok,) = d.call.value(1)(""); }
  function c(address payable d) public { if (!d.send(1)) { } }
  function e(address payable d) public { if (!d.send(1) || 1==1) { revert(); } }
  function f(address payable d) public { require(d.send(1)); }
  function g(address payable d) public { (bool ok,) = d.call.value(1)(""); require(ok); }`);
  assert.deepEqual(at(src, "unhandled"), ["a:3", "b:4", "c:5", "e:6"]);
});

test("unprotected ether: anyone can be paid a fixed amount; a withdraw of one's own balance is not", () => {
  const src = c05(`  mapping(address => uint) bal; address owner;
  function a() public payable { msg.sender.transfer(1 ether); }
  function b() public { uint v = bal[msg.sender]; bal[msg.sender] = 0; msg.sender.transfer(v); }
  function c() public { require(msg.sender == owner); msg.sender.transfer(address(this).balance); }
  function d() public payable { msg.sender.transfer(msg.value); }`);
  assert.deepEqual(at(src, "unprotected-ether"), ["a:4"]);
});

test("timestamp: comparisons and modulo, through a local; not a plain log of the time", () => {
  const src = c05(`  uint last;
  function a(uint s) public { if (s + 5 days == block.timestamp) { last = 1; } }
  function b() public { uint t = block.timestamp; if (t % 15 == 0) { last = 2; } }
  function c() public { last = now; }`);
  assert.deepEqual(at(src, "timestamp"), ["a:4", "b:5"]);
});

test("transaction ordering: a payout from state another function sets, both lines", () => {
  const src = c05(`  address payable winner;
  function play() public { winner = msg.sender; }
  function pay() public payable { winner.transfer(msg.value); }`);
  assert.deepEqual(at(src, "tod").sort(), ["pay:5", "play:4"]);
});

test("overflow: raw arithmetic before 0.8, not SafeMath, not a checked subtraction, nothing at 0.8", () => {
  const src = c05(`  mapping(address => uint) bal;
  function a(uint v) public { bal[msg.sender] += v; }
  function b(uint v) public { require(bal[msg.sender] >= v); bal[msg.sender] -= v; }
  function c(uint x, uint y) public pure returns (uint z) { z = x + y; require(z >= x); }
  function d(uint8 p) public { uint8 u = 0; u = u + p; }`);
  assert.deepEqual(at(src, "overflow"), ["a:4", "d:7"]);
  assert.deepEqual(at(src.replace("^0.5.0", "^0.8.20"), "overflow"), []);
});

test("tx.origin: compared for authority; not the EOA check against msg.sender", () => {
  const src = c05(`  function a(address o) public { require(tx.origin == o); }
  function b() public { require(tx.origin == msg.sender); }`);
  assert.deepEqual(at(src, "tx-origin"), ["a:3"]);
});

test("attachLocations: a file-level finding of the class gets every instance, and its first line", () => {
  const src = c05(`  address payable d;
  function a() public { d.send(1); }
  function b() public { d.send(2); }`);
  const f = { id: "SAFE-0026", sev: "high", title: "Unchecked", file: "C.sol", line: 1, fn: null };
  const out = attachLocations([f], src, { label: "C.sol" });
  assert.equal(out.findings.length, 1);
  assert.deepEqual(out.findings[0].locations.map((l) => l.line), [4, 5]);
  assert.equal(out.findings[0].line, 4);
});

test("attachLocations: where no finding describes it, one per function, through the precision pass", () => {
  const src = c05(`  address owner;
  modifier onlyOwner() { require(msg.sender == owner); _; }
  function a() public payable { msg.sender.transfer(1 ether); }
  function b() public onlyOwner { msg.sender.transfer(1 ether); }`);
  const out = attachLocations([], src, { label: "C.sol" });
  assert.deepEqual(out.findings.map((f) => `${f.id}:${f.fn}`), ["SAFE-0006:a"]);
  assert.deepEqual(out.dropped.map((d) => `${d.id}:${d.fn}:${d.rule}`), ["SAFE-0006:b:caller-checked"]);
});

test("a member call is not a call to this contract's function of the same name", () => {
  // msg.sender.transfer() used to resolve to the ERC-20 transfer() below, whose
  // msg.sender read like an access check, and the unprotected payout was dropped.
  const src = c05(`  mapping(address => uint) balanceOf;
  function transfer(address to, uint v) public returns (bool) { balanceOf[msg.sender] -= v; balanceOf[to] += v; return true; }
  function gift() public payable { msg.sender.transfer(1 ether); }`);
  const out = attachLocations([], src, { label: "C.sol" });
  assert.ok(out.findings.some((f) => f.id === "SAFE-0006" && f.fn === "gift"));
});

test("SARIF carries the other instances as relatedLocations; annotations name them", () => {
  const result = {
    target: "/w", engine: { version: "t" }, counts: { critical: 0, high: 1, medium: 0, low: 0, info: 0 },
    findings: [{ id: "SAFE-0026", sev: "high", title: "Unchecked", file: "C.sol", line: 4, detail: "x",
      locations: [{ line: 4, fn: "a", note: "a" }, { line: 9, fn: "b", note: "b" }] }],
  };
  const r = toSarif(result).runs[0].results[0];
  assert.equal(r.locations[0].physicalLocation.region.startLine, 4);
  assert.deepEqual(r.relatedLocations.map((l) => l.physicalLocation.region.startLine), [9]);
  assert.match(githubAnnotations(result), /also at line 9/);
});

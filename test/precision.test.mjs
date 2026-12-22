/**
 * The precision pass, rule by rule — and, for every rule that removes
 * something, the case where it must NOT. A drop rule without its "keeps the
 * real bug" twin is how a precision pass quietly becomes a recall bug.
 */
import test from "node:test";
import assert from "node:assert/strict";
import { refine, projectIndex } from "../lib/precision.mjs";

const F = (id, sev, fn = null, line = 1) => ({ id, sev, title: id, file: "x.sol", line, fn, detail: "" });
const run = (src, findings, extra = {}) => refine(findings, src, projectIndex({ "x.sol": src, ...extra }));
const dropped = (out) => out.dropped.map((d) => `${d.id}:${d.rule}`);

test("an interface's declaration is not code: dropped", () => {
  const src = `interface IToken { function mint(address to, uint256 a) external; }`;
  const out = run(src, [F("SAFE-0006", "critical", "mint")]);
  assert.deepEqual(dropped(out), ["SAFE-0006:bodiless"]);
});

test("a same-named function WITH a body keeps the finding", () => {
  const src = `interface I { function mint(address,uint256) external; }
contract T { mapping(address=>uint) b; function mint(address to, uint256 a) external { b[to] += a; } }`;
  const out = run(src, [F("SAFE-0006", "critical", "mint", 2)]);
  assert.equal(out.kept.length, 1, "an unguarded mint is the bug the detector exists for");
});

test("internal and private helpers are not reachable: dropped; public ones are kept", () => {
  const src = `contract C { function _pay(address t) internal { (bool ok,) = t.call(""); require(ok); }
  function pay(address t) external { (bool ok,) = t.call(""); require(ok); } }`;
  const out = run(src, [F("SAFE-0029", "critical", "_pay"), F("SAFE-0029", "critical", "pay")]);
  assert.deepEqual(dropped(out), ["SAFE-0029:not-external"]);
  assert.equal(out.kept[0].fn, "pay");
});

test("a modifier counts only when its definition checks the caller", () => {
  const src = `contract C { address owner; uint n;
  modifier onlyOwner() { require(msg.sender == owner); _; }
  modifier onlyUninitialized() { require(n == 0); _; }
  function a() external onlyOwner { n = 1; }
  function b() external onlyUninitialized { n = 1; } }`;
  const out = run(src, [F("SAFE-0006", "critical", "a"), F("SAFE-0006", "critical", "b")]);
  assert.deepEqual(dropped(out), ["SAFE-0006:caller-checked"]);
  assert.equal(out.kept[0].fn, "b", "a state guard is not an access check — the Parity wallet bug");
});

test("an inherited guard in another scanned file is evidence", () => {
  const parent = `abstract contract Auth { address owner; modifier authorized() { require(msg.sender == owner, "no"); _; } }`;
  const child = `contract Child is Auth { uint x; function setX(uint v) external authorized { x = v; } }`;
  const out = refine([F("SAFE-0006", "critical", "setX")], child, projectIndex({ "Auth.sol": parent, "x.sol": child }));
  assert.deepEqual(dropped(out), ["SAFE-0006:caller-checked"]);
});

test("Parity-style only_uninitialized without a definition is not trusted by name", () => {
  const src = `contract W { uint n; function initWallet(address[] o) only_uninitialized { n = o.length; } }`;
  const out = run(src, [F("SAFE-0008", "critical", "initWallet")]);
  assert.equal(out.kept.length, 1);
});

test("initialisers that revert once set are one-shot", () => {
  const src = `contract P { uint160 price; function initialize(uint160 p) external { require(price == 0, "AI"); price = p; } }`;
  const out = run(src, [F("SAFE-0008", "critical", "initialize")]);
  assert.deepEqual(dropped(out), ["SAFE-0008:one-shot"]);
});

test("a mint that is paid for is meant to be public; a free one is not", () => {
  const src = `interface IERC20 { function transferFrom(address,address,uint) external returns (bool); }
contract V { IERC20 asset; mapping(address=>uint) s;
  function mint(uint a) external { require(asset.transferFrom(msg.sender, address(this), a)); s[msg.sender] += a; }
  function mintFree(address to, uint a) external { s[to] += a; } }`;
  const out = run(src, [F("SAFE-0053", "critical", "mint"), F("SAFE-0053", "critical", "mintFree")]);
  assert.deepEqual(dropped(out), ["SAFE-0053:paid-mint"]);
  assert.equal(out.kept[0].fn, "mintFree");
});

test("reentrancy: guarded, stipend-only and CEI are dropped; the textbook case is kept", () => {
  const src = `contract B { mapping(address=>uint) bal; bool locked;
  modifier nonReentrant() { require(!locked); locked = true; _; locked = false; }
  function g() external nonReentrant { (bool ok,) = msg.sender.call{value: bal[msg.sender]}(""); require(ok); bal[msg.sender] = 0; }
  function s() external { uint a = bal[msg.sender]; bal[msg.sender] = 0; payable(msg.sender).transfer(a); }
  function c() external { uint a = bal[msg.sender]; bal[msg.sender] = 0; (bool ok,) = msg.sender.call{value: a}(""); require(ok); }
  function bad() external { (bool ok,) = msg.sender.call{value: bal[msg.sender]}(""); require(ok); bal[msg.sender] = 0; } }`;
  const out = run(src, ["g", "s", "c", "bad"].map((n) => F("SAFE-0001", "critical", n)));
  assert.deepEqual(out.dropped.map((d) => d.fn).sort(), ["c", "g", "s"]);
  assert.deepEqual(out.kept.map((k) => k.fn), ["bad"]);
});

test("a detector whose construct is absent from the file is dropped", () => {
  const src = `contract Plain { uint x; function set(uint v) external { x = v; } }`;
  const out = run(src, [F("SAFE-0067", "high"), F("SAFE-0062", "high"), F("SAFE-0033", "critical"), F("SAFE-0042", "high"), F("SAFE-0058", "high")]);
  assert.equal(out.kept.length, 0);
});

test("the construct present keeps the finding", () => {
  const src = `contract R { mapping(address=>uint) rewardOf; uint rewardRate;
  function claim() external { rewardOf[msg.sender] += rewardRate; }
  function roll() external view returns (uint) { return uint(keccak256(abi.encodePacked(block.timestamp))) % 6; }
  function f(address t, bytes calldata d) external { (bool ok,) = t.delegatecall(d); require(ok); } }`;
  const out = run(src, [F("SAFE-0067", "high"), F("SAFE-0042", "high"), F("SAFE-0033", "critical")]);
  assert.equal(out.kept.length, 3);
});

test("the AMM itself is not a spot-price consumer, but an interface declaring getReserves is", () => {
  const amm = `contract Pair { uint112 r0; uint112 r1; function getReserves() external view returns (uint112, uint112) { return (r0, r1); } }`;
  const consumer = `interface IPair { function getReserves() external view returns (uint112, uint112); }
contract Lend { IPair p; function price() public view returns (uint) { (uint112 a, uint112 b) = p.getReserves(); return uint(a) * 1e18 / b; } }`;
  assert.equal(run(amm, [F("SAFE-0022", "critical")]).kept.length, 0);
  assert.equal(run(consumer, [F("SAFE-0022", "critical")]).kept.length, 1);
});

test("overflow: 0.8 without unchecked dropped, floating pragma downgraded, pinned 0.7 kept", () => {
  const a = `pragma solidity ^0.8.20; contract A { uint x; function f() external { x = x + 1; } }`;
  const b = `pragma solidity >=0.7.0 <0.9.0; contract B { uint x; function f() external { x = x + 1; } }`;
  const c = `pragma solidity =0.7.6; contract C { uint x; function f() external { x = x + 1; } }`;
  assert.equal(run(a, [F("SAFE-0016", "critical")]).kept.length, 0);
  const rb = run(b, [F("SAFE-0016", "critical")]);
  assert.equal(rb.kept[0].sev, "medium");
  assert.equal(rb.kept[0].precision.was, "critical");
  assert.equal(run(c, [F("SAFE-0016", "critical")]).kept[0].sev, "critical");
});

test("locked ether: kept when ether can come in and never leave", () => {
  const src = `contract Jar { receive() external payable {} }`;
  assert.equal(run(src, [F("SAFE-0040", "high")]).kept.length, 1);
  const out = `contract Jar { address o; receive() external payable {} function w() external { payable(o).transfer(address(this).balance); } }`;
  assert.equal(run(out, [F("SAFE-0040", "high")]).kept.length, 0);
});

test("double claim: dropped when the payout is debited, kept when it is not", () => {
  const src = `contract W { mapping(address=>uint) b;
  function ok() external { uint a = b[msg.sender]; b[msg.sender] = 0; payable(msg.sender).transfer(a); }
  function bad() external { payable(msg.sender).transfer(b[msg.sender]); } }`;
  const out = run(src, [F("SAFE-0249", "high", "ok"), F("SAFE-0249", "high", "bad")]);
  assert.deepEqual(out.kept.map((k) => k.fn), ["bad"]);
});

test("tx.origin used as a refund receiver is not authentication; tx.origin == owner is", () => {
  const value = `contract S { address r; function f() external { address payable to = r == address(0) ? payable(tx.origin) : payable(r); to.transfer(1); } }`;
  const auth = `contract W { address owner; function f() external { require(tx.origin == owner); } }`;
  assert.equal(run(value, [F("SAFE-0007", "high")]).kept.length, 0);
  assert.equal(run(auth, [F("SAFE-0007", "high")]).kept.length, 1);
});

test("nothing is silent: every drop carries a rule and a reason", () => {
  const src = `interface I { function mint(address,uint) external; }`;
  const out = run(src, [F("SAFE-0006", "critical", "mint")]);
  assert.ok(out.dropped[0].rule && out.dropped[0].reason.length > 20);
});

test("a finding the pass cannot parse around is kept, not lost", () => {
  const out = refine([F("SAFE-0006", "critical", "mint")], "this is not solidity {{{", null);
  assert.equal(out.kept.length, 1);
});

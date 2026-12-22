/**
 * The second set of local detectors (lib/local-logic.mjs): each catches its
 * bug, and each stays silent on the fixed version of the same contract.
 */
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { localFindings } from "../lib/local.mjs";

const FIX = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "bench", "fixtures");
const ids = (src) => localFindings(src).map((f) => `${f.id}:${f.fn}`);
const read = (kind, name) => fs.readFileSync(path.join(FIX, kind, name), "utf8");

const PAIRS = [
  ["y-Admin_Unprotected.sol", "SAFE-0006:setAdmin"],
  ["y-Auction_PushRefund.sol", "SAFE-0037:bid"],
  ["y-Registry_GasLoop.sol", "SAFE-0244:register"],
  ["y-Riddle_Preimage.sol", "SAFE-0252:solve"],
  ["y-Bonus_CrossFunction.sol", "SAFE-0002:claimBonus"],
  ["y-Bounty_OrderDependence.sol", "SAFE-0057:claim"],
];

for (const [file, expected] of PAIRS) {
  test(`${file}: caught when vulnerable, silent when fixed`, () => {
    assert.ok(ids(read("vulnerable", file)).includes(expected), `expected ${expected}`);
    const loud = localFindings(read("clean", file)).filter((f) => f.sev === "critical" || f.sev === "high");
    assert.deepEqual(loud.map((f) => f.id), [], "no high or critical local finding on the fixed version");
  });
}

test("a constructor with the wrong name is an unguarded owner write", () => {
  const src = `pragma solidity ^0.4.24;
contract Missing { address private owner; modifier onlyowner { require(msg.sender == owner); _; }
  function missing() public { owner = msg.sender; }
  function withdraw() public onlyowner { owner.transfer(this.balance); } }`;
  const f = localFindings(src).find((x) => x.id === "SAFE-0006");
  assert.equal(f.fn, "missing");
  assert.match(f.detail, /looks like a constructor/);
});

test("the legacy constructor with the exact contract name is not flagged", () => {
  const src = `pragma solidity ^0.4.15;
contract Wallet { address owner; function Wallet() public { owner = msg.sender; }
  function kill() public { require(msg.sender == owner); selfdestruct(owner); } }`;
  assert.deepEqual(ids(src).filter((x) => x.startsWith("SAFE-0006")), []);
});

test("a one-shot initialiser is not an unguarded owner write", () => {
  const src = `pragma solidity ^0.8.20;
contract P { address owner; function init(address o) external { require(owner == address(0)); owner = o; }
  function f() external { require(msg.sender == owner); } }`;
  assert.deepEqual(ids(src), []);
});

test("a negated used-flag is not an authority", () => {
  const src = `pragma solidity ^0.8.20;
contract C { mapping(address=>bool) paid; mapping(address=>uint) owed;
  function claim() external { require(!paid[msg.sender]); paid[msg.sender] = true; (bool ok,) = payable(msg.sender).call{value: owed[msg.sender]}(""); require(ok); }
  function reset(address w) external { paid[w] = false; } }`;
  assert.ok(!ids(src).some((x) => x.startsWith("SAFE-0006")));
});

test("SFC-0001: shrinking or caller-sizing a storage array, not growing it by one", () => {
  const src = `pragma solidity ^0.4.25;
contract W { uint[] codes; uint[] log;
  function pop() public { codes.length--; }
  function set(uint key, uint v) public { if (codes.length <= key) codes.length = key + 1; codes[key] = v; }
  function add() public { log.length += 1; } }`;
  assert.deepEqual(ids(src).filter((x) => x.startsWith("SFC-0001")), ["SFC-0001:pop", "SFC-0001:set"]);
});

test("SFC-0002: an inverted balance check before a debit", () => {
  const bad = `pragma solidity ^0.4.24; contract W { mapping(address=>uint) balances;
  function withdraw(uint amount) public { require(amount >= balances[msg.sender]); msg.sender.transfer(amount); balances[msg.sender] -= amount; } }`;
  const good = bad.replace("amount >= balances", "amount <= balances");
  assert.deepEqual(ids(bad).filter((x) => x.startsWith("SFC")), ["SFC-0002:withdraw"]);
  assert.deepEqual(ids(good).filter((x) => x.startsWith("SFC")), []);
});

test("SAFE-0005: a modifier that calls back into the caller before the body", () => {
  const src = `pragma solidity ^0.4.24;
contract M { mapping(address=>uint) bal;
  modifier supportsToken() { require(Bank(msg.sender).supportsToken() == 1); _; }
  modifier hasNoBalance { require(bal[msg.sender] == 0); _; }
  function airDrop() hasNoBalance supportsToken public { bal[msg.sender] += 20; } }
contract Bank { function supportsToken() external pure returns (uint) { return 1; } }`;
  assert.ok(ids(src).includes("SAFE-0005:airDrop"));
});

test("SAFE-0016: a raw multiplication that sets the debited amount in a SafeMath contract", () => {
  const src = `pragma solidity ^0.4.16; library SafeMath { function sub(uint a, uint b) internal pure returns (uint) { return a - b; } }
contract T { using SafeMath for uint256; mapping(address=>uint) balances;
  function batch(address[] r, uint256 v) public { uint cnt = r.length; uint256 amount = uint256(cnt) * v;
    require(v > 0 && balances[msg.sender] >= amount); balances[msg.sender] = balances[msg.sender].sub(amount); } }`;
  assert.ok(ids(src).includes("SAFE-0016:batch"));
});

test("a storage-growing loop capped by a require is not unbounded", () => {
  const src = `pragma solidity ^0.8.20; contract R { address[] m;
  function add(uint n) external { require(n <= 10); for (uint i = 0; i < n; i++) m.push(msg.sender); } }`;
  assert.deepEqual(ids(src), []);
});

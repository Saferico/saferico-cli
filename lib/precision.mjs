/**
 * The precision pass: take back the findings the source itself disproves.
 *
 * The engine matches shapes, and code written by careful people is full of the
 * same shapes with the guard right next to them: an interface that declares
 * `mint` with no body, an `internal` helper that a guarded function calls, a
 * withdraw that burns the shares it pays out. Measured on OpenZeppelin, Safe,
 * Uniswap v2/v3 and solmate, the raw engine put a critical on 37% of files —
 * a reviewer who sees that learns to skip criticals, which is the one thing a
 * security tool must never teach.
 *
 * The rules this file keeps, all of them, every time:
 *
 *   1. EVIDENCE, NOT NAMES. A finding goes only when the scanned text shows
 *      the thing that makes it untrue: the modifier, the check, the burn, the
 *      absence of the construct the detector describes. Never because a
 *      function is called `safeSomething`.
 *   2. NOTHING SILENT. Every drop and every downgrade is listed with its rule
 *      and its reason, in the JSON, the SARIF and the table. `--raw` turns the
 *      whole pass off.
 *   3. RECALL IS THE BUDGET. bench/run.mjs measures the labelled bugs before
 *      and after; a rule that costs one of them does not ship.
 *
 * "Evidence" can come from a parent contract in the same scan: Safe's
 * OwnerManager inherits the `authorized` modifier from SelfAuthorized.sol, and
 * reading one file alone would miss it.
 */
import { parse, pragmaIs08, statements } from "./solidity.mjs";

/* ── detector families ─────────────────────────────────────────────────── */

const ACCESS = new Set([
  "SAFE-0006", "SAFE-0008", "SAFE-0010", "SAFE-0013", "SAFE-0015", "SAFE-0035", "SAFE-0036",
  "SAFE-0053", "SAFE-0055", "SAFE-0096", "SAFE-0116", "SAFE-0227", "SAFE-0233", "SAFE-0246",
]);
const ARBITRARY_CALL = new Set(["SAFE-0029", "SAFE-0028", "SAFE-0117"]);
const REENTRANCY = new Set(["SAFE-0001", "SAFE-0002", "SAFE-0003", "SAFE-0004", "SAFE-0005", "SAFE-0305"]);
const SIGNATURE = new Set(["SAFE-0044", "SAFE-0045", "SAFE-0046", "SAFE-0047", "SAFE-0112", "SAFE-0113", "SAFE-0114", "SAFE-0115"]);
/* Classes whose truth depends on how the CALLER uses a building block. */
const USAGE = new Set([
  ...REENTRANCY, ...SIGNATURE, ...ARBITRARY_CALL,
  "SAFE-0022", "SAFE-0033", "SAFE-0040", "SAFE-0049", "SAFE-0080", "SAFE-0101", "SAFE-0124", "SAFE-0146",
]);

/* ── evidence ──────────────────────────────────────────────────────────── */

const SENDER = String.raw`(?:msg\.sender|_msgSender\(\s*\))`;
/* An ACCESS check, not any line that mentions the caller: `require(bal[msg.sender] >= a)`
   reads the caller's balance and lets anyone through. What counts: the caller
   compared with someone, the caller looked up in a role/owner table, or a
   named check function given the caller. */
const ROLE_TABLE = String.raw`\w*(?:owner|admin|auth|operator|minter|role|whitelist|governor|controller|keeper|manager|signer|guardian|member|trusted)\w*`;
const CALLER_CHECK = new RegExp(
  String.raw`${SENDER}\s*(?:==|!=)|(?:==|!=)\s*${SENDER}` +
  String.raw`|\b(?:require|assert|if)\s*\(\s*!?\s*${ROLE_TABLE}\s*\[\s*${SENDER}\s*\]` +
  String.raw`|\b(?:hasRole|isOwner|isAdmin|isAuthorized|_isAuthorized|isApprovedForAll|isOperator|isModuleEnabled|authorized|canCall)\s*\([^;]*${SENDER}` +
  String.raw`|\b(?:_check(?:Owner|Role|Authorized|CanCall|ProxyAdmin|Sender)\w*|_authorize\w*|_require\w*(?:Owner|Admin|Auth|Role|Self|Caller|Sender)\w*|requireSelfCall|_onlyOwner|_onlyRole)\s*\(`,
  "i"
);
const GUARD_MODIFIER = /^(only\w*|auth|authorized|requiresAuth|restricted|ifAdmin|onlyRole|onlyOwner|onlyGovernance|onlyProxy|onlySelf|isAuthorized|whenAuthorized|guarded|ownerOnly|adminOnly)$/i;
const ONE_SHOT = new RegExp(
  String.raw`(?:require|assert)\s*\(\s*[\w.\[\]]+\s*==\s*(?:0\b|address\(\s*0\s*\)|false\b)` +
  String.raw`|if\s*\(\s*[\w.\[\]]+\s*(?:!=\s*(?:0|address\(\s*0\s*\))|>\s*0|==\s*true)\s*\)\s*(?:\{[^}]*)?(?:revert|throw)` +
  String.raw`|require\s*\(\s*!\s*\w*[iI]nitiali[sz]ed` + String.raw`|_disableInitializers\s*\(`
);
const REENTRANCY_GUARD = /^(nonReentrant\w*|lock|noReentrancy|reentrancyGuard|noReenter|mutex|nonReentrantView)$/i;
const SIG_RECOVERY = /\becrecover\s*\(|\.(?:recover|tryRecover)\s*\(|ECDSA\.|SignatureChecker|isValidSignature(?:Now)?\s*\(|checkSignatures|checkNSignatures/;
const CHAIN_BOUND = /block\.chainid|\bchainid\s*\(\s*\)|\bEIP712\b|_hashTypedDataV4|_domainSeparatorV4|DOMAIN_SEPARATOR|domainSeparator\s*\(/;
const NONCE = /\bnonces?\b|_useNonce|_useCheckedNonce|usedHashes|usedSignatures|\bexecuted\s*\[|\bclaimed\s*\[|isUsed\s*\[|_invalidate/;
const ETHER_OUT = /\{\s*value\s*:|functionCallWithValue|functionDelegateCall|\.call\.value\s*\(|\.transfer\s*\(\s*[^,()]*(?:\([^()]*\))?[^,()]*\)|\.send\s*\(|sendValue\s*\(|selfdestruct\s*\(|\bdelegatecall\b|\bcall\s*\(\s*(?:gas|sub\s*\()/;
const PRICE_READ = /getReserves|\bslot0\s*\(|\breserve[01]\b|sqrtPriceX96|\.observe\s*\(|getAmountsOut|getAmountOut\b|latestAnswer|latestRoundData|\.consult\s*\(|getPrice\s*\(/;
const SWAP_CALL = /\.\s*(?:swap|swapExact\w*|swapTokens\w*|exactInput\w*|exactOutput\w*)\s*\(|getAmountsOut/;
/* Accrual, not the word: a bounty's `reward` is a number, not reward accounting. */
const REWARD = /rewardPerToken|rewardPerShare|accRewardPerShare|rewardRate|rewardDebt|pendingReward|updateReward|\bearned\s*\(|emission|\binterest\w*|\byield\w*|accrue\w*|stakingReward|rewardsDuration|periodFinish/i;
const VOTES = /\b(?:getVotes|getPastVotes|getPriorVotes|castVote\w*|_moveDelegateVotes|delegatee|numCheckpoints|checkpoints|votingPower)\b|\b_?delegate\s*\(\s*\w+\s*,\s*\w+\s*\)/;
const RANDOM = /blockhash|prevrandao|block\.difficulty|\bdifficulty\b|keccak256\s*\([^;]*(?:block\.timestamp|\bnow\b|block\.number)/;
const EXTERNAL_PULL = /[\w)\]]\s*\.\s*(?:safeTransferFrom|transferFrom)\s*\(/;
const BALANCE_DIFF = /balanceOf\s*\(\s*address\s*\(\s*this\s*\)\s*\)[\s\S]{0,400}?(?:-|\.sub\s*\()|balance[01]?\s*\(\s*\)\s*\.\s*sub|\bbalance\w*Before\b|\bbefore\w*Balance\b/;
const CALLBACK = /_safeMint\s*\(|safeBatchTransferFrom\s*\(|onERC(?:721|1155)(?:Batch)?Received|_checkOnERC\w*|_doSafe\w*AcceptanceCheck|_updateWithAcceptanceCheck|tokensReceived|_callTokensReceived|ERC1155TokenReceiver\s*\(|ERC721TokenReceiver\s*\(/;
const ARITH = /[\w)\]]\s*[+\-*/%]\s*[\w(]|\+\+|--|[+\-*/%]=/;
const NAMESPACED = /@custom:storage-location|erc7201|__gap\b|StorageSlot\.|keccak256\s*\(\s*"eip1967/i;
const DEBIT = /\b\w*(?:claimed|paid|done|used|redeemed|withdrawn|settled)\w*\s*=\s*true\s*;|_burn\w*\s*\(|[\w)\]]\s*-=|\]\s*(?:\.\w+)*\s*=\s*0\s*;|\bdelete\s+[\w.]+\s*\[|\]\s*=\s*true\s*;|\.sub\s*\(|=\s*\w+\s*-\s*\w+/;

export { CALLER_CHECK, GUARD_MODIFIER, NOT_A_CALLER_GUARD, ONE_SHOT, REENTRANCY_GUARD };

/* ── one file plus what it inherits ────────────────────────────────────── */

/** Everything a rule may consult about one file. */
export function context(source, project = null) {
  const p = parse(source);
  const ancestors = [];
  const seen = new Set();
  const visit = (names) => {
    for (const n of names) {
      if (seen.has(n)) continue;
      seen.add(n);
      const hit = project && project.get(n);
      if (hit && hit.parsed !== p) {
        ancestors.push(hit);
        const u = hit.parsed.units.find((x) => x.name === n);
        if (u) visit(u.parents);
      }
    }
  };
  for (const u of p.units) visit(u.parents);
  const allFns = [...p.functions, ...ancestors.flatMap((a) => a.parsed.functions)];
  const allMods = [...p.modifiers, ...ancestors.flatMap((a) => a.parsed.modifiers)];
  const withAncestors = p.clean + "\n" + ancestors.map((a) => a.parsed.clean).join("\n");
  return { p, ancestors, allFns, allMods, withAncestors };
}

/** Index of every contract in a set of sources, for inheritance lookups. */
export function projectIndex(sources) {
  const map = new Map();
  for (const [file, src] of Object.entries(sources || {})) {
    let parsed;
    try { parsed = parse(src); } catch (e) { continue; }
    for (const u of parsed.units) if (!map.has(u.name)) map.set(u.name, { file, parsed });
  }
  return map;
}

const named = (ctx, name) => (name ? ctx.p.functions.filter((f) => f.name === name) : []);

/** The function a finding points at: same name, nearest declaration line. */
function target(ctx, f) {
  const list = named(ctx, f.fn);
  if (!list.length) return null;
  const withBody = list.filter((x) => x.hasBody);
  const pool = withBody.length ? withBody : list;
  return pool.slice().sort((a, b) => Math.abs(a.line - (f.line || 0)) - Math.abs(b.line - (f.line || 0)))[0];
}

/** Bodies of the functions this one calls, one or two levels down, incl. super. */
function reach(ctx, fn, depth = 2) {
  const out = [];
  const seen = new Set([fn]);
  let frontier = [fn];
  for (let d = 0; d < depth; d++) {
    const next = [];
    for (const g of frontier) {
      /* Own functions only: `msg.sender.transfer(x)` is the address's
         transfer, not this contract's transfer(), and following it into the
         ERC-20 one made its `msg.sender` read like an access check. */
      for (const m of g.body.matchAll(/(?:^|[^\w.])(?:(?:super|this)\s*\.\s*)?([A-Za-z_]\w*)\s*\(/g)) {
        for (const h of ctx.allFns) {
          if (h.name === m[1] && h.hasBody && !seen.has(h)) { seen.add(h); out.push(h); next.push(h); }
        }
      }
    }
    frontier = next;
  }
  return out;
}

const text = (ctx, fn, depth = 2) => [fn.body, ...reach(ctx, fn, depth).map((g) => g.body)].join("\n");

/* A modifier counts as an access check when its definition, in this scan,
   checks the caller. Only when the definition is NOT in the scan (inherited
   from a dependency that was excluded) does the name decide — and never a
   state guard like `only_uninitialized`, which is how Parity lost $150M:
   it was a one-shot check that anyone could pass. */
const NOT_A_CALLER_GUARD = /^only_?(?:un)?initiali|^only_?(?:once|when|if|after|before|during|not|in|while|during)/i;
function modifierGuards(ctx, fn) {
  return fn.modifiers.some((m) => {
    const def = ctx.allMods.find((x) => x.name === m);
    if (def) return CALLER_CHECK.test(reachText(ctx, def));
    return GUARD_MODIFIER.test(m) && !NOT_A_CALLER_GUARD.test(m);
  });
}
const reachText = (ctx, fn) => text(ctx, fn, 2);

const isLibraryOnly = (ctx) =>
  ctx.p.units.length > 0 &&
  ctx.p.units.every((u) => u.kind === "library" || u.kind === "interface") &&
  ctx.p.units.some((u) => u.kind === "library") &&
  ctx.p.functions.filter((f) => f.unitKind === "library").every((f) => f.visibility === "internal" || f.visibility === "private") &&
  !/\bstorage\b/.test(ctx.p.functions.filter((f) => f.unitKind === "library").map((f) => f.params).join(" "));

/* ── the rules ─────────────────────────────────────────────────────────── */
/* Each rule: { id, applies(f), test(f, ctx, fn) → reason | null, action }.
   action is "drop" or a severity to downgrade to. */

const R = [];
const rule = (id, applies, action, test) => R.push({ id, applies, action, test });
const ids = (...list) => (f) => list.includes(f.id);
const inSet = (set) => (f) => set.has(f.id);

/* Declarations, not code. */
rule("bodiless", (f) => !!f.fn, "drop", (f, ctx) => {
  const list = named(ctx, f.fn);
  return list.length && list.every((x) => !x.hasBody)
    ? `${f.fn}() is only declared here, with no body; the code that runs is defined elsewhere`
    : null;
});

/* Not reachable from outside. */
rule("not-external", (f) => !!f.fn && (ACCESS.has(f.id) || ARBITRARY_CALL.has(f.id)), "drop", (f, ctx) => {
  const list = named(ctx, f.fn).filter((x) => x.hasBody);
  return list.length && list.every((x) => x.visibility === "internal" || x.visibility === "private")
    ? `${f.fn}() is ${list[0].visibility}: no outside caller can reach it directly, so access control belongs to the function that calls it`
    : null;
});

/* The caller is checked. */
rule("caller-checked", (f) => !!f.fn && ACCESS.has(f.id), "drop", (f, ctx, fn) => {
  if (!fn || !fn.hasBody) return null;
  if (modifierGuards(ctx, fn)) return `${f.fn}() has an access modifier (${fn.modifiers.join(", ")}) that checks the caller`;
  if (CALLER_CHECK.test(text(ctx, fn))) return `${f.fn}() checks msg.sender before acting (in its body or in a function it calls)`;
  /* `super.grantRole(...)` lands on a parent whose own modifier checks the
     caller (OpenZeppelin's onlyRole). The guard is on the callee, not here. */
  const viaSuper = [...fn.body.matchAll(/\bsuper\s*\.\s*([A-Za-z_]\w*)\s*\(/g)].map((m) => m[1]);
  const callee = reach(ctx, fn, 1).find((g) => viaSuper.includes(g.name) && modifierGuards(ctx, g));
  return callee ? `${f.fn}() hands over to super.${callee.name}(), whose ${callee.modifiers.join(", ")} modifier checks the caller` : null;
});

rule("caller-checked-call", (f) => !!f.fn && ARBITRARY_CALL.has(f.id), "low", (f, ctx, fn) => {
  if (!fn || !fn.hasBody) return null;
  return modifierGuards(ctx, fn) || CALLER_CHECK.test(text(ctx, fn))
    ? `only an authorised caller of ${f.fn}() chooses the call target; an attacker cannot`
    : null;
});

/* Initialisers that can run once. */
rule("one-shot", (f) => !!f.fn && (f.id === "SAFE-0008" || (f.id === "SAFE-0006" && /^(?:initiali[sz]e|init|setup|__\w+_init)\w*$/i.test(f.fn))), "drop", (f, ctx, fn) => {
  if (!fn || !fn.hasBody) return null;
  if (fn.modifiers.some((m) => /^(initializer|reinitializer|onlyInitializing)$/.test(m))) return `${f.fn}() carries the initializer modifier`;
  return ONE_SHOT.test(text(ctx, fn)) ? `${f.fn}() reverts once it has run (it requires an unset value that it then sets)` : null;
});

/* Mints and deposits that are paid for. */
rule("paid-mint", (f) => !!f.fn && ["SAFE-0006", "SAFE-0053"].includes(f.id) && /^(?:mint|deposit|join|stake|addLiquidity|wrap|buy)\w*$/i.test(f.fn), "drop", (f, ctx, fn) => {
  if (!fn || !fn.hasBody) return null;
  const t = text(ctx, fn, 3);
  if (EXTERNAL_PULL.test(t)) return `${f.fn}() pulls the caller's tokens in with transferFrom before crediting, so anyone is meant to call it`;
  if (BALANCE_DIFF.test(t)) return `${f.fn}() credits only what the contract's balance shows it received, so anyone is meant to call it`;
  if (/\bmsg\.value\b/.test(t) || fn.mutability === "payable") return `${f.fn}() is paid for with the ether sent, so anyone is meant to call it`;
  return null;
});

/* Reentrancy. */
rule("reentrancy-guard", inSet(REENTRANCY), "drop", (f, ctx, fn) => {
  if (fn) return fn.modifiers.some((m) => REENTRANCY_GUARD.test(m)) ? `${f.fn}() has a reentrancy guard (${fn.modifiers.join(", ")})` : null;
  const callers = ctx.p.functions.filter((x) => x.hasBody && /\.call\s*[{(]|\.transfer\s*\(|\.send\s*\(|\.\s*safeTransfer/.test(x.body)
    && (x.visibility === "external" || x.visibility === "public"));
  return callers.length && callers.every((x) => x.modifiers.some((m) => REENTRANCY_GUARD.test(m)))
    ? "every public function here that makes an external call has a reentrancy guard"
    : null;
});

rule("stipend-only", (f) => !!f.fn && REENTRANCY.has(f.id), "drop", (f, ctx, fn) => {
  if (!fn || !fn.hasBody) return null;
  const t = fn.body;
  const calls = t.match(/\.\s*(?:call|delegatecall|staticcall|send|transfer|safeTransfer\w*|transferFrom|functionCall\w*)\s*[({]/g) || [];
  const stipend = (t.match(/\.\s*(?:send|transfer)\s*\(\s*[^,()]*(?:\([^()]*\))?[^,()]*\)/g) || []).length;
  return calls.length && calls.length === stipend
    ? `${f.fn}() only sends ether with send()/transfer(), which forward 2,300 gas: too little to re-enter`
    : null;
});

rule("checks-effects-interactions", (f) => !!f.fn && REENTRANCY.has(f.id) && f.id !== "SAFE-0002", "drop", (f, ctx, fn) => {
  if (!fn || !fn.hasBody) return null;
  const vars = new Set([...ctx.p.stateVars, ...ctx.ancestors.flatMap((a) => a.parsed.stateVars)].map((v) => v.name));
  if (!vars.size) return null;
  const sts = statements(fn);
  const isCall = (s) => /\.\s*(?:call|delegatecall|send|transfer)\s*[({]|\.call\.value/.test(s);
  // Interface calls (`token.foo(`) could reach anywhere; only judge plain value calls.
  if (sts.some((s) => /\b[A-Z]\w*\s*\([^)]*\)\s*\.\s*\w+\s*\(/.test(s.text))) return null;
  const first = sts.findIndex((s) => isCall(s.text));
  if (first < 0) return null;
  const writes = (s) => [...vars].some((v) => new RegExp(String.raw`(^|[^\w.])${v}\b(\s*\[[^\]]*\])*(\.\w+)*\s*(=(?!=)|\+=|-=|\*=|\/=|\+\+|--)|\bdelete\s+${v}\b|(\+\+|--)\s*${v}\b`).test(s));
  const after = sts.slice(first + 1).some((s) => writes(s.text));
  const before = sts.slice(0, first).some((s) => writes(s.text));
  return before && !after ? `${f.fn}() updates its state before the external call and writes nothing after it (checks-effects-interactions)` : null;
});

rule("library-internal-access", (f) => ACCESS.has(f.id) || ARBITRARY_CALL.has(f.id), "drop", (f, ctx) =>
  isLibraryOnly(ctx) ? "this file is a library of internal functions: no outside caller can reach any of them, so access control belongs to the contract that calls them" : null);

rule("library-usage", (f) => !f.fn && USAGE.has(f.id), "low", (f, ctx) =>
  isLibraryOnly(ctx) ? "this file is a library of internal functions with no storage of its own; whether it is used safely is decided by the contract that calls it" : null);

/* Constructs a detector needs, absent from the file. */
const needs = (id, re, why, where = "clean") => rule(`needs:${id}`, ids(...[].concat(id)), "drop", (f, ctx) =>
  re.test(where === "with-ancestors" ? ctx.withAncestors : ctx.p.clean) ? null : why);
needs(["SAFE-0067", "SAFE-0220"], REWARD, "nothing in this file accrues or pays rewards or interest");
needs("SAFE-0049", /MerkleProof|\bmerkle\w*|processProof|verifyProof|\bbytes32\s*\[\s*\]\s*(?:calldata|memory)\s+\w*proof/i, "this file verifies no Merkle proof");
needs("SAFE-0062", VOTES, "this file keeps no votes, checkpoints or vote delegation");
needs(["SAFE-0033", "SAFE-0028", "SAFE-0117"], /\bdelegatecall\b/, "this file makes no delegatecall", "with-ancestors");
needs("SAFE-0042", RANDOM, "nothing in this file derives randomness from block data");
needs(["SAFE-0045", "SAFE-0113", "SAFE-0044", "SAFE-0112", "SAFE-0047"], SIG_RECOVERY, "this file verifies no signature", "with-ancestors");
needs(["SAFE-0022", "SAFE-0101"], PRICE_READ, "this file reads no AMM reserves or oracle price");
needs("SAFE-0058", SWAP_CALL, "this file calls no swap, so it has no slippage bound to set");
needs("SAFE-0146", /\bmsg\.value\b/, "this file never reads msg.value");
needs("SAFE-0061", /\b_?execute\w*\s*\(/, "this file executes no proposal or queued operation");
needs(["SAFE-0107", "SAFE-0052"], EXTERNAL_PULL, "this contract pulls no outside token in with transferFrom; it is the token, and a fee would come from a token it does not implement");
needs("SAFE-0016", ARITH, "this file does no arithmetic");

rule("is-the-amm", ids("SAFE-0022", "SAFE-0101", "SAFE-0058"), "drop", (f, ctx) =>
  ctx.p.functions.some((x) => x.hasBody && x.unitKind !== "interface" && (x.name === "getReserves" || x.name === "swap")) ||
  ctx.p.stateVars.some((v) => v.name === "slot0")
    ? "this contract IS the pool; price reads and slippage bounds belong to the contracts that trade with it"
    : null);

rule("chain-bound", ids("SAFE-0045", "SAFE-0044"), "drop", (f, ctx) =>
  CHAIN_BOUND.test(ctx.withAncestors) && (f.id === "SAFE-0045" || NONCE.test(ctx.withAncestors))
    ? "the signed digest is bound to the chain (EIP-712 domain or block.chainid)" + (f.id === "SAFE-0044" ? " and to a nonce" : "")
    : null);

rule("nonce-used", ids("SAFE-0113", "SAFE-0069"), "drop", (f, ctx) =>
  NONCE.test(ctx.withAncestors) && /\+\+|\+=\s*1|_useNonce|_useCheckedNonce|=\s*true|\bdelete\b/.test(ctx.p.clean)
    ? "a nonce or used-flag is consumed for each signature"
    : null);

rule("zero-signer-checked", ids("SAFE-0112"), "drop", (f, ctx) =>
  /(?:==|!=)\s*address\s*\(\s*0\s*\)/.test(ctx.p.clean) && SIG_RECOVERY.test(ctx.p.clean)
    ? "the recovered signer is compared with address(0)"
    : null);

rule("ether-has-exit", ids("SAFE-0040"), "drop", (f, ctx) => {
  if (ctx.p.units.length && ctx.p.units.every((u) => u.kind !== "contract")) return "nothing here is deployed on its own (abstract contracts, libraries, interfaces); the contract that inherits this decides how ether leaves";
  if (ETHER_OUT.test(ctx.withAncestors)) return "the contract can send ether out (call/transfer/send/delegatecall)";
  if (!/\bpayable\b|\breceive\s*\(|\bfallback\s*\(/.test(ctx.withAncestors)) return "no function here accepts ether, so none can be locked by design";
  return null;
});

rule("msg-value-loop", ids("SAFE-0146"), "drop", (f, ctx) => {
  const loops = [...ctx.p.clean.matchAll(/\b(for|while)\s*\(/g)];
  const inLoop = loops.some((m) => {
    const open = ctx.p.clean.indexOf("{", m.index);
    return open > 0 && /\bmsg\.value\b/.test(ctx.p.clean.slice(open, open + 1200));
  });
  return !inLoop && !/\bmulticall\b|\bdelegatecall\b/i.test(ctx.p.clean)
    ? "msg.value is never read inside a loop or a multicall here"
    : null;
});

rule("token-callback", ids("SAFE-0147"), "drop", (f, ctx, fn) => {
  if (!fn || !fn.hasBody) return null;
  return CALLBACK.test(text(ctx, fn, 3)) ? null : `${f.fn}() moves only ERC-20 tokens, which call no receiver hook`;
});
rule("is-the-token", ids("SAFE-0147"), "low", (f, ctx) =>
  /function\s+(?:_checkOnERC\w*|_doSafe\w*AcceptanceCheck|_updateWithAcceptanceCheck)\s*\(/.test(ctx.p.clean) || /contract\s+\w*ERC(?:721|1155)\b/.test(ctx.p.clean)
    ? "this contract is the ERC-721/1155 token itself; the receiver hook is the standard's, called after balances move"
    : null);

rule("debited", ids("SAFE-0249", "SAFE-0068"), "drop", (f, ctx, fn) => {
  if (!fn || !fn.hasBody) return null;
  return DEBIT.test(text(ctx, fn, 2)) ? `${f.fn}() debits what it pays (burn, decrement or zeroing) so the same entitlement cannot be paid twice` : null;
});

rule("view-loop", ids("SAFE-0080", "SAFE-0124"), "drop", (f, ctx, fn) =>
  fn && (fn.mutability === "view" || fn.mutability === "pure") ? `${f.fn}() is ${fn.mutability}: it holds and moves no funds, so it cannot lock any` : null);

rule("caller-sized-loop", ids("SAFE-0080", "SAFE-0124", "SAFE-0038"), "low", (f, ctx, fn) => {
  if (!fn || !fn.hasBody) return null;
  const params = [...fn.params.matchAll(/([A-Za-z_]\w*)\s*(?:,|$)/g)].map((m) => m[1]);
  // `uint256 n = ids.length;` makes n caller-sized too.
  for (const m of fn.body.matchAll(/\b(?:uint\d*\s+)?([A-Za-z_]\w*)\s*=\s*([A-Za-z_]\w*)\.length\s*;/g)) if (params.includes(m[2])) params.push(m[1]);
  const bounds = [...fn.body.matchAll(/for\s*\([^;]*;\s*[^;<]*<=?\s*([\w.]+)/g)].map((m) => m[1].replace(/\.length$/, ""));
  return bounds.length && bounds.every((b) => params.includes(b))
    ? `the loop in ${f.fn}() runs over an argument its caller passes in, so only the caller can make it too long`
    : null;
});

rule("unchecked-erc20-handled", ids("SAFE-0027", "SAFE-0208"), "drop", (f, ctx) => {
  const sts = ctx.p.functions.flatMap((fn) => statements(fn).map((s) => s.text));
  const raw = sts.filter((s) => /[\w)\]]\s*\.\s*(?:transfer|transferFrom|approve)\s*\(/.test(s) && !/\.\s*transfer\s*\(\s*[^,()]*\)/.test(s));
  if (!raw.length) return /safeTransfer|SafeERC20|SafeTransferLib/.test(ctx.p.clean) ? "every token transfer goes through SafeERC20/SafeTransferLib" : null;
  const handled = raw.every((s) => /^\s*(?:require|assert|if|return|bool\b|\(\s*bool)|^\s*[\w.]+\s*=(?!=)/.test(s.replace(/^\s*(?:else\s+)?/, "")) || /require\s*\(|if\s*\(\s*!/.test(s));
  if (!handled) return null;
  return f.id === "SAFE-0027" ? "every ERC-20 transfer's return value is checked" : null;
});
rule("unchecked-erc20-nonstandard", ids("SAFE-0208"), "medium", (f, ctx) =>
  /\bif\s*\(\s*!\s*[\w.]+\s*\.\s*(?:transfer|transferFrom)\s*\(|require\s*\(\s*[\w.]+\s*\.\s*(?:transfer|transferFrom)\s*\(/.test(ctx.p.clean)
    ? "the boolean is checked; the remaining risk is a token like USDT that returns nothing, which makes this call revert rather than lose funds"
    : null);

/* Rounding needs a division. A vault that credits shares 1:1 has none. */
rule("no-division", ids("SAFE-0018"), "drop", (f, ctx) =>
  /[\w)\]]\s*\/(?![/*])\s*[\w(]|\.div\s*\(|mulDiv/.test(ctx.p.clean) ? null : "nothing in this file divides, so there is no rounding to exploit");

/* Fee-on-transfer: true of any vault that credits the amount it asked for,
   but only bites if the token takes a fee — and here the token is one fixed
   address chosen at deployment, not something a caller passes in. */
rule("fixed-asset", ids("SAFE-0052", "SAFE-0107"), "medium", (f, ctx) =>
  /\b(?:I?ERC20\w*|IERC20Metadata|address)\s+(?:public\s+|private\s+|internal\s+)*immutable\s+_?(?:asset|token|underlying|want|stakingToken|_asset|_underlying)\w*\b/.test(ctx.withAncestors)
    ? "the token is a single immutable address fixed at deployment: this only loses funds if the deployer picks a fee-on-transfer or rebasing token, which is a deployment choice to document, not a code path an attacker controls"
    : null);

/* A signature check that recovers, rejects the zero address, compares with the
   stored signer, bounds s against malleability and binds chain and nonce. */
rule("sound-signature", ids("SAFE-0047"), "drop", (f, ctx) => {
  const c = ctx.withAncestors;
  const recovers = /\becrecover\s*\(|ECDSA\.(?:recover|tryRecover)|SignatureChecker\./.test(c);
  const zero = /(?:==|!=)\s*address\s*\(\s*0\s*\)/.test(c) || /ECDSA\./.test(c);
  const malleable = /0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0/i.test(c) || /ECDSA\./.test(c);
  const signer = /==\s*(?:signer|_signer|owner|authority|verifier)\b|\b(?:signer|_signer|owner|authority|verifier)\s*==/.test(c);
  return recovers && zero && malleable && signer && CHAIN_BOUND.test(c) && NONCE.test(c)
    ? "the recovered signer is checked against zero and against the stored signer, s is bounded against malleability, and the digest binds the chain and a nonce"
    : null;
});

rule("pragma-floats-to-08", ids("SAFE-0016"), "medium", (f, ctx) => {
  const p = ctx.p.pragma.replace(/\s+/g, "");
  const upper = /<0\.(\d+)/.exec(p);
  const open = /^>=0\.[4-7]\.\d+$/.test(p) || (upper && Number(upper[1]) >= 9 && /^>=?0\.[4-7]/.test(p));
  return open ? `the pragma (${ctx.p.pragma.trim()}) also admits 0.8+, where this arithmetic is checked; it only wraps if built with an older compiler, and pinning ^0.8 settles it` : null;
});
rule("pragma-08", ids("SAFE-0016"), "drop", (f, ctx) =>
  pragmaIs08(ctx.p.pragma) && !/\bunchecked\s*\{/.test(ctx.p.clean) ? "the pragma requires Solidity 0.8+, which reverts on overflow, and there is no unchecked block" : null);
rule("safemath", ids("SAFE-0016"), "medium", (f, ctx) =>
  /\busing\s+\w*SafeMath\w*\s+for\b|\bSafeMath\.|\.(?:add|sub|mul)\s*\(/.test(ctx.withAncestors)
    ? "pre-0.8, but the arithmetic is routed through SafeMath; what is left to review is any raw operator outside it"
    : null);

/* A library of internal pure functions holds no state and moves no value:
   whether its arithmetic can wrap is decided by the numbers its callers pass
   it, which is where a reviewer has to look. Still reported, at medium. */
rule("pure-math-library", ids("SAFE-0016"), "medium", (f, ctx) =>
  isLibraryOnly(ctx) && ctx.p.functions.filter((x) => x.unitKind === "library" && x.hasBody).every((x) => x.mutability === "pure")
    ? "every function here is an internal pure library function: it holds no state, and whether its arithmetic wraps depends on what callers pass in"
    : null);

rule("namespaced-storage", ids("SAFE-0033", "SAFE-0034"), "drop", (f, ctx) =>
  NAMESPACED.test(ctx.p.src) ? "storage is namespaced (ERC-1967/ERC-7201 slots or a __gap), which is what prevents the collision" : null);
rule("stateless-delegator", ids("SAFE-0033"), "drop", (f, ctx) =>
  ctx.p.stateVars.length === 0 && !ctx.ancestors.some((a) => a.parsed.stateVars.length) ? "the contract declares no storage of its own for a delegatecall to collide with" : null);

rule("admin-checked", ids("SAFE-0036", "SAFE-0013"), "drop", (f, ctx) =>
  /(?:msg\.sender|_msgSender\(\s*\))\s*(?:==|!=)\s*\w*[aA]dmin\w*|\w*[aA]dmin\w*\s*(?:==|!=)\s*(?:msg\.sender|_msgSender\(\s*\))|ifAdmin|_checkProxyAdmin/.test(ctx.withAncestors)
    ? "the caller is compared with the admin before any admin action" : null);

rule("self-immutable", ids("SAFE-0234"), "drop", (f, ctx) => {
  const imm = [...ctx.p.clean.matchAll(/\bimmutable\s+(\w+)\s*(=\s*([^;]+))?;/g)];
  return imm.length && imm.every((m) => /address\s*\(\s*this\s*\)/.test(m[3] || "")) ? "the only immutable is address(this), kept on purpose to detect delegatecalls" : null;
});

rule("tx-origin-not-auth", ids("SAFE-0007"), "drop", (f, ctx) => {
  const uses = [...ctx.p.clean.matchAll(/\btx\.origin\b/g)];
  if (!uses.length) return "this file never reads tx.origin";
  return uses.every((m) => {
    const lineStart = ctx.p.clean.lastIndexOf("\n", m.index) + 1;
    const lineText = ctx.p.clean.slice(lineStart, ctx.p.clean.indexOf("\n", m.index));
    return !/tx\.origin\s*(==|!=)|(==|!=)\s*tx\.origin/.test(lineText);
  }) ? "tx.origin is used as a value (for example a refund receiver), never in an authorisation check" : null;
});

rule("fixed-slots", ids("SAFE-0032"), "low", (f, ctx) => {
  const st = [...ctx.p.clean.matchAll(/\bsstore\s*\(\s*([A-Za-z_]\w*)\s*,/g)];
  if (!st.length || /\bcalldatacopy\s*\(/.test(ctx.p.clean)) return null;
  const consts = new Set([...ctx.withAncestors.matchAll(/\bbytes32\s+(?:(?:internal|private|public)\s+)?constant\s+(\w+)/g)].map((m) => m[1]));
  const locals = new Set([...ctx.p.clean.matchAll(/\bbytes32\s+(\w+)\s*=\s*(\w+)\s*;/g)].filter((m) => consts.has(m[2])).map((m) => m[1]));
  return st.every((m) => consts.has(m[1]) || locals.has(m[1]))
    ? "every sstore in assembly writes a fixed, named storage slot (a bytes32 constant); no input chooses where it writes"
    : null;
});
rule("is-the-proxy", ids("SAFE-0129"), "drop", (f, ctx) => {
  if (/constructor\s*\([^)]*\)[^{]*\{[^}]*_disableInitializers\s*\(/.test(ctx.p.clean)) return "the constructor calls _disableInitializers(), which is what an implementation's constructor should do";
  const fallbacks = ctx.allFns.filter((x) => x.kind === "fallback" && x.hasBody);
  return fallbacks.some((x) => /\bdelegatecall\b/.test(text(ctx, x, 2)))
    ? "this contract is the proxy itself; what its constructor stores is the proxy's own state, not the implementation's"
    : null;
});
rule("library-primitive", ids("SAFE-0049", "SAFE-0032"), "low", (f, ctx) =>
  isLibraryOnly(ctx) ? "this is a library primitive; its callers decide what it is used for" : null);

/* ── apply ─────────────────────────────────────────────────────────────── */

const RANK = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };

/**
 * Refine the findings of ONE file.
 * @param {object[]} findings  as analyzeSource produces them
 * @param {string} source      the file's text
 * @param {Map} [project]      projectIndex() of every file in the same scan
 * @returns {{kept: object[], dropped: object[], downgraded: object[]}}
 */
export function refine(findings, source, project = null) {
  const kept = [], dropped = [], downgraded = [];
  let ctx;
  try { ctx = context(source, project); } catch (e) { return { kept: findings.slice(), dropped, downgraded }; }
  for (const f of findings) {
    const fn = target(ctx, f);
    let outcome = null;
    for (const r of R) {
      if (!r.applies(f)) continue;
      let why = null;
      try { why = r.test(f, ctx, fn); } catch (e) { why = null; }
      if (!why) continue;
      if (r.action === "drop") { outcome = { rule: r.id, why, drop: true }; break; }
      if (!outcome && RANK[r.action] < RANK[f.sev]) outcome = { rule: r.id, why, to: r.action };
    }
    if (!outcome) { kept.push(f); continue; }
    const note = { id: f.id, severity: f.sev, title: f.title, file: f.file, line: f.line, fn: f.fn || null, rule: outcome.rule, reason: outcome.why };
    if (outcome.drop) { dropped.push(note); continue; }
    kept.push({ ...f, sev: outcome.to, precision: { was: f.sev, rule: outcome.rule, reason: outcome.why } });
    downgraded.push({ ...note, to: outcome.to });
  }
  return { kept, dropped, downgraded };
}

export const RULE_COUNT = () => R.length;

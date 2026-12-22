/**
 * Local detectors, second set: the bug classes the bench showed the engine
 * weakest on — access control, denial of service, front-running, and two
 * reentrancy shapes it does not model.
 *
 * Each one is narrow on purpose. A detector here earns its place by firing on
 * the textbook case AND staying silent on audited code (bench/run.mjs measures
 * both on every CI run), so every condition below is a piece of evidence the
 * bug needs, not a hint that it might be there.
 */
import { lineAt, statements } from "./solidity.mjs";
import { CALLER_CHECK, GUARD_MODIFIER, NOT_A_CALLER_GUARD, ONE_SHOT, REENTRANCY_GUARD } from "./precision.mjs";

const SENDER = String.raw`(?:msg\.sender|_msgSender\(\s*\))`;
/* `msg.sender.transfer(x)` in old code, `payable(msg.sender).transfer(x)` in new. */
const PAYEE = (who) => String.raw`(?:payable\s*\(\s*${who}\s*\)|${who})`;
const reachable = (fn) => fn.hasBody && (fn.visibility === "public" || fn.visibility === "external")
  && fn.kind !== "constructor" && fn.mutability !== "view" && fn.mutability !== "pure";
const legacyConstructor = (fn, p) => fn.kind === "function" && fn.unit && fn.name === fn.unit && !/^0\.(?:[5-9]|\d\d)/.test(p.pragma.replace(/[^\d.]/g, ""));
const esc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

/** Does this function check its caller (modifier defined in the file, or its body)? */
function guarded(fn, p) {
  for (const m of fn.modifiers) {
    const def = p.modifiers.find((x) => x.name === m);
    if (def ? CALLER_CHECK.test(def.body) : GUARD_MODIFIER.test(m) && !NOT_A_CALLER_GUARD.test(m)) return true;
  }
  return CALLER_CHECK.test(fn.body);
}

/** State variables the contract itself treats as an authority: compared with the caller somewhere. */
function authorities(p) {
  const names = new Set();
  const all = p.clean;
  for (const v of p.stateVars) {
    const n = esc(v.name);
    const scalar = new RegExp(String.raw`${SENDER}\s*(?:==|!=)\s*${n}\b|\b${n}\s*(?:==|!=)\s*${SENDER}`);
    const table = new RegExp(String.raw`\b${n}\s*\[\s*${SENDER}\s*\]`);
    if (scalar.test(all)) names.add(v.name);
    /* A role table: `require(admins[msg.sender])`. Positive checks only — a
       negated one, `require(!paid[msg.sender])`, is a used-flag, not a role —
       and only under a name that says role. */
    else if (/^mapping/.test(v.type) && /bool/.test(v.type)
      && /owner|admin|auth|operator|minter|role|whitelist|governor|controller|keeper|manager|signer|guardian|member|trusted|allowed/i.test(v.name)
      && new RegExp(String.raw`(?:require|if)\s*\(\s*${n}\s*\[\s*${SENDER}\s*\]`).test(all) && table.test(all)) names.add(v.name);
  }
  return names;
}

const hit = (id, fn, p, offset, detail) => ({ id, fn: fn.name, line: offset != null ? lineAt(p.clean, offset) : fn.line, detail });

/* ── access control ────────────────────────────────────────────────────── */

/** SAFE-0006: anyone can write the variable the contract checks callers against. */
function unprotectedAuthorityWrite(p) {
  const auth = authorities(p);
  if (!auth.size) return [];
  const out = [];
  for (const fn of p.functions) {
    if (!reachable(fn) || legacyConstructor(fn, p) || guarded(fn, p)) continue;
    if (fn.modifiers.some((m) => /^(initializer|reinitializer)$/.test(m)) || ONE_SHOT.test(fn.body)) continue;
    for (const a of auth) {
      const m = new RegExp(String.raw`\b${esc(a)}\s*(?:\[[^\]]*\]\s*)?=(?!=)`).exec(fn.body);
      if (!m) continue;
      const looksLikeCtor = fn.unit && fn.name.toLowerCase() === fn.unit.toLowerCase() || /^constructor$/i.test(fn.name);
      out.push(hit("SAFE-0006", fn, p, fn.bodyStart + m.index, looksLikeCtor
        ? `${fn.name}() looks like a constructor but is an ordinary public function: anyone can call it and set ${a}, the variable this contract checks callers against.`
        : `${fn.name}() sets ${a} — the variable this contract checks callers against — and anyone can call it.`));
      break;
    }
  }
  return out;
}

/** SFC-0001: a public function moves a storage array's length (pre-0.6), opening writes anywhere in storage. */
function arrayLengthWrite(p) {
  const out = [];
  const arrays = new Set(p.stateVars.filter((v) => /\[\s*\]/.test(v.type)).map((v) => v.name));
  for (const fn of p.functions) {
    if (!reachable(fn) || guarded(fn, p)) continue;
    const params = [...fn.params.matchAll(/([A-Za-z_]\w*)\s*(?:,|$)/g)].map((x) => x[1]);
    for (const a of arrays) {
      // Shrinking can underflow; assigning from a caller's value sets any size. `+= 1` does neither.
      const shrink = new RegExp(String.raw`\b${esc(a)}\.length\s*(?:--|-=)|--\s*${esc(a)}\.length`).exec(fn.body);
      const set = new RegExp(String.raw`\b${esc(a)}\.length\s*=(?!=)\s*([^;]+);`).exec(fn.body);
      const m = shrink || (set && params.some((x) => new RegExp(String.raw`\b${esc(x)}\b`).test(set[1])) ? set : null);
      if (!m) continue;
      out.push(hit("SFC-0001", fn, p, fn.bodyStart + m.index,
        `${fn.name}() changes ${a}.length directly and anyone can call it. Shrinking below zero or growing to a caller-chosen size lets an index reach any storage slot, including the owner's.`));
      break;
    }
  }
  return out;
}

/** SFC-0002: a withdrawal whose balance check points the wrong way. */
function invertedBalanceCheck(p) {
  const out = [];
  for (const fn of p.functions) {
    if (!reachable(fn)) continue;
    const m = new RegExp(String.raw`require\s*\(\s*(\w+)\s*>=?\s*(\w+)\s*\[\s*${SENDER}\s*\]\s*\)`).exec(fn.body);
    if (!m) continue;
    const [, amount, book] = m;
    if (!new RegExp(String.raw`\b${esc(book)}\s*\[\s*${SENDER}\s*\]\s*-=\s*${esc(amount)}\b|\b${esc(book)}\s*\[\s*${SENDER}\s*\]\s*=\s*${esc(book)}\s*\[\s*${SENDER}\s*\]\s*-\s*${esc(amount)}\b`).test(fn.body)) continue;
    out.push(hit("SFC-0002", fn, p, fn.bodyStart + m.index,
      `${fn.name}() requires ${amount} to be at least ${book}[msg.sender] and then subtracts it: the check is inverted, so a caller can withdraw more than they hold.`));
  }
  return out;
}

/* ── denial of service ─────────────────────────────────────────────────── */

/** SAFE-0037: refunding a stored recipient in a way that reverts if they refuse. */
function pushRefund(p) {
  const out = [];
  const auth = authorities(p);
  const addrs = new Set(p.stateVars.filter((v) => /^address/.test(v.type)).map((v) => v.name).filter((n) => !auth.has(n)));
  for (const fn of p.functions) {
    if (!reachable(fn)) continue;
    for (const a of addrs) {
      const A = esc(a);
      const m = new RegExp(String.raw`require\s*\(\s*${PAYEE(A)}\s*\.\s*send\s*\(|(?:\b|payable\s*\(\s*)${A}\s*\)?\s*\.\s*transfer\s*\(\s*[^,()]*(?:\([^()]*\))?[^,()]*\)\s*;`).exec(fn.body);
      if (!m) continue;
      if (!new RegExp(String.raw`\b${A}\s*=(?!=)`).test(fn.body.slice(m.index))) continue;
      out.push(hit("SAFE-0037", fn, p, fn.bodyStart + m.index,
        `${fn.name}() pays the previous ${a} back and reverts if that fails, then replaces ${a}. A ${a} that is a contract rejecting ether blocks every later call: use a pull-payment.`));
      break;
    }
  }
  return out;
}

/** SAFE-0244: a loop that grows storage, bounded by a large constant or by a count the caller passes. */
function storageGrowthLoop(p) {
  const out = [];
  const arrays = new Set(p.stateVars.filter((v) => /\[\s*\]/.test(v.type)).map((v) => v.name));
  if (!arrays.size) return out;
  for (const fn of p.functions) {
    if (!reachable(fn)) continue;
    const params = [...fn.params.matchAll(/\buint\d*\s+(?:memory\s+|calldata\s+)?([A-Za-z_]\w*)/g)].map((m) => m[1]);
    for (const m of fn.body.matchAll(/\bfor\s*\([^;]*;\s*[\w.]+\s*<=?\s*([\w.]+)\s*;[^)]*\)\s*\{/g)) {
      const bound = m[1];
      const big = /^\d+$/.test(bound) && Number(bound) >= 100;
      if (!big && !params.includes(bound)) continue;
      // A caller's count that is capped first is not unbounded.
      if (!big && new RegExp(String.raw`(?:require\s*\(\s*${esc(bound)}\s*<=?\s*\w+|if\s*\(\s*${esc(bound)}\s*>=?\s*\w+\s*\)\s*(?:\{\s*)?revert)`).test(fn.body)) continue;
      const open = m.index + m[0].length - 1;
      let d = 0, end = open;
      for (; end < fn.body.length; end++) { if (fn.body[end] === "{") d++; else if (fn.body[end] === "}" && --d === 0) break; }
      const loop = fn.body.slice(open, end);
      const grows = [...arrays].some((a) => new RegExp(String.raw`\b${esc(a)}\s*\.\s*push\s*\(|\b${esc(a)}\.length\s*(?:\+=|\+\+)`).test(loop));
      if (!grows) continue;
      out.push(hit("SAFE-0244", fn, p, fn.bodyStart + m.index,
        `${fn.name}() grows a storage array inside a loop of ${big ? bound : `${bound} (passed by the caller)`} iterations. Each call costs gas in proportion, and the array it builds makes later operations over it hit the block gas limit.`));
      break;
    }
  }
  return out;
}

/* ── front-running ─────────────────────────────────────────────────────── */

/** SAFE-0252: paying whoever submits the preimage of a public hash — a watcher copies the answer. */
function preimageReward(p) {
  const out = [];
  for (const fn of p.functions) {
    if (!reachable(fn)) continue;
    const params = [...fn.params.matchAll(/([A-Za-z_]\w*)\s*(?:,|$)/g)].map((m) => m[1]);
    if (!params.length) continue;
    const P = params.map(esc).join("|");
    const m = new RegExp(String.raw`(?:keccak256|sha3|sha256)\s*\([^;]*\b(?:${P})\b[^;]*\)\s*==|==\s*(?:keccak256|sha3|sha256)\s*\([^;]*\b(?:${P})\b`).exec(fn.body);
    if (!m) continue;
    // A hash that binds the caller (commit-reveal done right) cannot be copied by someone else.
    const around = fn.body.slice(Math.max(0, m.index - 120), m.index + m[0].length + 160);
    if (new RegExp(String.raw`(?:keccak256|sha3|sha256)\s*\([^;]*${SENDER}`).test(around)) continue;
    if (!new RegExp(String.raw`${PAYEE(SENDER)}\s*\.\s*(?:transfer|send)\s*\(|${PAYEE(SENDER)}\s*\.\s*call\s*(?:\{\s*value|\.value)|\.\s*(?:safeTransfer|transfer)\s*\(\s*${SENDER}\s*,`).test(fn.body)) continue;
    out.push(hit("SAFE-0252", fn, p, fn.bodyStart + m.index,
      `${fn.name}() pays the caller for submitting a value whose hash matches. The answer is visible in the mempool, so anyone can copy it with a higher gas price and be paid instead: use commit-reveal.`));
  }
  return out;
}

/** SAFE-0057: the reward a caller is paid can be changed by another transaction that lands first. */
function rewardOrderDependence(p) {
  const out = [];
  const funded = p.stateVars.map((v) => v.name).filter((n) => new RegExp(String.raw`\b${esc(n)}\s*=\s*msg\.value\b`).test(p.clean));
  for (const fn of p.functions) {
    if (!reachable(fn) || guarded(fn, p)) continue;
    for (const r of funded) {
      const R = esc(r);
      const m = new RegExp(String.raw`${PAYEE(SENDER)}\s*\.\s*(?:transfer|send)\s*\(\s*${R}\s*\)|${PAYEE(SENDER)}\s*\.\s*call\s*\{\s*value\s*:\s*${R}\s*\}`).exec(fn.body);
      if (!m) continue;
      if (new RegExp(String.raw`\b${R}\s*(?:==|>=|<=)|(?:==|>=|<=)\s*${R}\b`).test(fn.body)) continue; // caller states the amount it expects
      out.push(hit("SAFE-0057", fn, p, fn.bodyStart + m.index,
        `${fn.name}() pays ${r}, which another function resets from msg.value. Whichever transaction is mined first decides what the caller gets: let the caller pass the amount they expect and require it.`));
      break;
    }
  }
  return out;
}

/** SAFE-0252: a game that stores each player's pick in plain storage before the other plays. */
function plaintextPicks(p) {
  if (/\b(?:keccak256|sha3|sha256)\s*\(/.test(p.clean)) return []; // some commitment scheme exists
  const out = [];
  for (const fn of p.functions) {
    if (!reachable(fn) || fn.mutability !== "payable" && !/msg\.value/.test(fn.body)) continue;
    const params = [...fn.params.matchAll(/\buint\d*\s+([A-Za-z_]\w*)/g)].map((m) => m[1]);
    const stored = params.find((x) => new RegExp(String.raw`\]\s*=\s*\w+\s*\([^;]*\b${esc(x)}\b|\]\s*\.\s*\w+\s*=\s*${esc(x)}\b`).test(fn.body));
    if (!stored) continue;
    if (!/%\s*\d/.test(p.clean) || !/\.\s*(?:send|transfer)\s*\(/.test(p.clean)) continue;
    out.push(hit("SAFE-0252", fn, p, null,
      `${fn.name}() stores the player's pick (${stored}) in plain storage, readable by the next player before they choose. Use commit-reveal: store a hash first, reveal after both have committed.`));
  }
  return out;
}

/* ── reentrancy the engine does not model ─────────────────────────────── */

/** SAFE-0005: a modifier calls out to the caller before the function body runs. */
function modifierCallout(p) {
  const out = [];
  for (const mod of p.modifiers) {
    const pre = mod.body.split(/\b_\s*;/)[0] || "";
    if (!new RegExp(String.raw`\b[A-Z]\w*\s*\(\s*${SENDER}\s*\)\s*\.\s*\w+\s*\(|${SENDER}\s*\.\s*call\b`).test(pre)) continue;
    for (const fn of p.functions) {
      if (!reachable(fn) || !fn.modifiers.includes(mod.name)) continue;
      if (fn.modifiers.some((m) => REENTRANCY_GUARD.test(m))) continue;
      if (!/(?:\+=|-=|=(?!=)|\+\+|--)/.test(fn.body)) continue;
      out.push(hit("SAFE-0005", fn, p, null,
        `${fn.name}() runs modifier ${mod.name}, which calls back into msg.sender before the body executes. The caller can re-enter ${fn.name}() from that callback while the checks in the other modifiers still pass.`));
    }
  }
  return out;
}

/** SAFE-0002: a public function calls a sibling that sends value, and only marks its own state afterwards. */
function crossFunctionCallout(p) {
  const out = [];
  const senders = new Set(p.functions.filter((f) => f.hasBody && /\.\s*call\s*(?:\{\s*value|\.value\s*\()/.test(f.body)).map((f) => f.name));
  if (!senders.size) return out;
  const vars = p.stateVars.map((v) => v.name);
  for (const fn of p.functions) {
    if (!reachable(fn) || fn.modifiers.some((m) => REENTRANCY_GUARD.test(m))) continue;
    for (const st of statements(fn)) {
      const call = /^\s*(?:this\s*\.\s*)?([A-Za-z_]\w*)\s*\(/.exec(st.text);
      if (!call || !senders.has(call[1]) || call[1] === fn.name) continue;
      const after = fn.body.slice(st.offset - fn.bodyStart + st.text.length);
      const w = vars.find((v) => new RegExp(String.raw`\b${esc(v)}\s*(?:\[[^\]]*\]\s*)*=(?!=)`).test(after));
      if (!w) continue;
      out.push(hit("SAFE-0002", fn, p, st.offset,
        `${fn.name}() calls ${call[1]}(), which sends ether, and updates ${w} only afterwards. The recipient can re-enter ${fn.name}() before ${w} is set.`));
      break;
    }
  }
  return out;
}

/* ── arithmetic ────────────────────────────────────────────────────────── */

/** SAFE-0016: a raw multiplication, in a SafeMath contract, that decides how much is debited. */
function rawMulAmount(p) {
  if (!/\busing\s+SafeMath\b|\.(?:mul|sub|add)\s*\(/.test(p.clean)) return [];
  if (/pragma\s+solidity\s+[^;]*0\.(?:8|9)\./.test(p.clean)) return [];
  const out = [];
  for (const fn of p.functions) {
    if (!reachable(fn)) continue;
    const m = /\b(?:uint\d*\s+)?([A-Za-z_]\w*)\s*=\s*([^;]*[\w)\]]\s*\*\s*[\w(][^;]*);/.exec(fn.body);
    if (!m || /\.mul\s*\(/.test(m[2]) || /^\s*\d+\s*\*\s*\d+\s*$/.test(m[2])) continue;
    const v = esc(m[1]);
    if (!new RegExp(String.raw`\.sub\s*\(\s*${v}\s*\)|>=\s*${v}\b|\b${v}\s*<=`).test(fn.body)) continue;
    out.push(hit("SAFE-0016", fn, p, fn.bodyStart + m.index,
      `${fn.name}() computes ${m[1]} with a raw * in a pre-0.8 contract that uses SafeMath elsewhere, then debits ${m[1]}. A multiplication that overflows to a small number passes the balance check (the BEC token bug): use .mul().`));
  }
  return out;
}

export const LOGIC_META = {
  "SFC-0001": {
    t: "Arbitrary Storage Write via Array Length", s: "critical", c: "Access Control", w: "SWC-124", cwe: "CWE-123",
    d: "Before Solidity 0.6 a dynamic array's length could be assigned. Underflowing it, or setting it from caller input, makes the array span all of storage, so an indexed write can overwrite any slot — the owner included.",
  },
  "SFC-0002": {
    t: "Inverted Balance Check", s: "critical", c: "Access Control", w: "SWC-123", cwe: "CWE-697",
    d: "The withdrawal requires the amount to be at least the caller's balance instead of at most, so the check admits every overdraft it was written to stop.",
  },
};

/* Used only when the engine's own database is not at hand (tests, a bare
   localFindings call). With an engine loaded, its title and text win. */
export const ENGINE_FALLBACK = {
  "SAFE-0006": { t: "Missing Access Control on Privileged Function", s: "critical", w: "SWC-105", cwe: "CWE-284", d: "A state-changing function that should be restricted can be called by anyone." },
  "SAFE-0037": { t: "DoS via Unexpected Revert in Loop / Push Payments", s: "high", w: "SWC-113", cwe: "CWE-400", d: "A payment to a recipient who can refuse it makes the whole call revert." },
  "SAFE-0244": { t: "Batch Operation Depends on Block Gas Limit", s: "medium", w: "SWC-128", cwe: "CWE-400", d: "Work proportional to an unbounded count eventually exceeds the block gas limit." },
  "SAFE-0252": { t: "Front-Runnable Reveal (No Commit-Reveal)", s: "medium", w: "SWC-114", cwe: "CWE-362", d: "A secret or choice is submitted in the clear and can be copied or countered from the mempool." },
  "SAFE-0057": { t: "Front-Running / Transaction Ordering Dependence", s: "high", w: "SWC-114", cwe: "CWE-362", d: "The outcome depends on which of two transactions is mined first." },
  "SAFE-0005": { t: "Reentrancy via Forced Callback Abuse", s: "high", w: "SWC-107", cwe: "CWE-841", d: "Execution passes to a caller-chosen contract inside a sensitive flow." },
  "SAFE-0002": { t: "Cross-Function Reentrancy", s: "critical", w: "SWC-107", cwe: "CWE-841", d: "State shared across functions is inconsistent during an external call." },
  "SAFE-0016": { t: "Integer Overflow / Underflow (pre-0.8 or unchecked)", s: "critical", w: "SWC-101", cwe: "CWE-190", d: "Arithmetic wraps around its type bounds." },
};

export function logicFindings(p) {
  return [
    ...unprotectedAuthorityWrite(p), ...arrayLengthWrite(p), ...invertedBalanceCheck(p),
    ...pushRefund(p), ...storageGrowthLoop(p),
    ...preimageReward(p), ...rewardOrderDependence(p), ...plaintextPicks(p),
    ...modifierCallout(p), ...crossFunctionCallout(p),
    ...rawMulAmount(p),
  ];
}

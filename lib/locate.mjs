/**
 * Every instance, on its own line.
 *
 * The engine answers per class: "this contract has a reentrancy". A reviewer,
 * a SARIF viewer and a CI annotation need per instance: "line 212, the call in
 * withdrawBalance(), and line 340, the send in buyTicket()". Slither has always
 * answered that way; a scanner that does not points at one bug and leaves the
 * other twenty-six to be found by hand.
 *
 * This file finds the instances of the classes where an instance is a
 * statement you can point at. analyzeSource then either lists them as the
 * `locations` of the finding that already describes the class, or, where no
 * finding does, adds one finding per function, which then goes through the
 * precision pass like any other.
 *
 * Same discipline as the precision pass: a location is a statement that has
 * the shape, never a guess. An overflow instance never becomes a new finding
 * at the database's critical: pre-0.8 arithmetic is everywhere in audited
 * code, and a scanner that adds a critical for every `a + b` teaches its
 * readers to stop reading criticals. Where no finding describes it, it
 * becomes a medium.
 */
import { lineAt, match, pragmaIs08 } from "./solidity.mjs";
import { CALLER_CHECK, REENTRANCY_GUARD } from "./precision.mjs";

const SENDER = String.raw`(?:msg\.sender|_msgSender\(\s*\))`;

/** Each class: the ids that describe it, and the id a new finding gets. */
export const CLASSES = {
  reentrancy:        { ids: ["SAFE-0001", "SAFE-0002", "SAFE-0003", "SAFE-0004", "SAFE-0305"], create: "SAFE-0001" },
  "reentrancy-stipend": { ids: ["SFC-0003"], create: "SFC-0003" },
  unhandled:         { ids: ["SAFE-0026", "SAFE-0131", "SAFE-0310", "SAFE-0258"], create: "SAFE-0026" },
  "unprotected-ether": { ids: ["SAFE-0006"], create: "SAFE-0006" },
  timestamp:         { ids: ["SAFE-0065", "SAFE-0309", "SAFE-0043"], create: "SAFE-0065" },
  tod:               { ids: ["SAFE-0057"], create: "SAFE-0057" },
  /* Created at medium, never the database's critical: raw arithmetic before
     0.8 is everywhere in audited code, and most of it is bounded by logic a
     pattern cannot see. A located instance is worth a look, not an alarm. */
  overflow:          { ids: ["SAFE-0016", "SAFE-0121", "SAFE-0030", "SAFE-0122"], create: "SAFE-0016", sev: "medium" },
  "tx-origin":       { ids: ["SAFE-0007"], create: "SAFE-0007" },
};

export const LOCATE_META = {
  "SFC-0003": {
    t: "State Written After an Ether Send (2,300-gas stipend)", s: "low", c: "Reentrancy", w: "SWC-107", cwe: "CWE-841",
    d: "Ether goes out with send() or transfer() before the function finishes writing state. The 2,300-gas stipend is too little to re-enter today, but it is a gas price, not a guarantee: EIP-1884 already broke contracts that relied on it. Write state first.",
  },
};

/* ── helpers over one parsed file ───────────────────────────────────────── */

const esc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
const isContract = (fn) => fn.unitKind === "contract" || fn.unitKind === "abstract";
const writable = (fn) => fn.hasBody && fn.mutability !== "view" && fn.mutability !== "pure";
const external = (fn) => fn.visibility === "public" || fn.visibility === "external";
const callable = (fn) => fn.kind === "function" && external(fn) && writable(fn);

/** Every ether-moving call in a function: offset, kind, recipient, amount. */
function valueCalls(p, fn) {
  const out = [];
  const lo = fn.bodyStart, hi = fn.end;
  const text = p.clean.slice(lo, hi + 1);
  const re = /([A-Za-z_][\w.]*(?:\s*\[[^\]]*\])*(?:\s*\([^()]*\))?)\s*\.\s*(call\s*\.\s*value\s*\(|call\s*\{\s*value\s*:|send\s*\(|transfer\s*\()/g;
  for (let m; (m = re.exec(text));) {
    const at = lo + m.index;
    const kw = m[2].replace(/\s+/g, "");
    let amount = "", end = -1;
    if (kw.startsWith("call{")) {
      const open = lo + m.index + m[0].length - 1 - (m[2].length - m[2].indexOf("{"));
      const close = match(p.clean, open);
      if (close < 0) continue;
      amount = p.clean.slice(open + 1, close).replace(/^\s*value\s*:/, "").split(",")[0];
      const callOpen = p.clean.indexOf("(", close);
      end = callOpen >= 0 ? match(p.clean, callOpen) : close;
    } else {
      const open = lo + m.index + m[0].length - 1;
      const close = match(p.clean, open);
      if (close < 0) continue;
      const args = p.clean.slice(open + 1, close);
      // .transfer(a, b) is an ERC-20 transfer, not ether.
      if (kw === "transfer(" && /,/.test(args.replace(/\([^()]*\)/g, ""))) continue;
      amount = args;
      end = close;
      if (kw.startsWith("call.value")) {
        const next = p.clean.slice(close + 1).match(/^\s*\(/);
        if (next) end = match(p.clean, close + 1 + next[0].length - 1);
      }
    }
    out.push({
      at, end: end < 0 ? at + m[0].length : end, line: lineAt(p.clean, at),
      kind: kw.startsWith("call") ? "call" : "stipend",
      recipient: m[1].replace(/\s+/g, ""), amount: amount.trim(),
    });
  }
  return out;
}

function stateNames(p) {
  return [...new Set(p.stateVars.map((v) => v.name))];
}

/** Does `text` write any of the state variables? */
function writesState(text, names) {
  if (!names.length) return false;
  const n = names.map(esc).join("|");
  return new RegExp(String.raw`(?:^|[^\w.])(?:${n})\s*(?:\[[^\]]*\]\s*)*(?:\.\s*\w+\s*)*(?:=(?!=)|\+=|-=|\*=|\/=|\+\+|--)` +
    String.raw`|\bdelete\s+(?:${n})\b|(?:\+\+|--)\s*(?:${n})\b|\b(?:${n})\s*(?:\[[^\]]*\]\s*)*\.\s*(?:push|pop)\s*\(`).test(text);
}

/** Text of the statement around offset `at`: from the previous ; { } to the next ;. */
function around(p, fn, at) {
  let s = at;
  while (s > fn.bodyStart && !/[;{}]/.test(p.clean[s - 1])) s--;
  return { prefix: p.clean.slice(s, at), start: s };
}

const guardedByModifier = (fn) => fn.modifiers.some((m) => REENTRANCY_GUARD.test(m));

/* ── the classes ───────────────────────────────────────────────────────── */

function reentrancy(p) {
  const out = [];
  const names = stateNames(p);
  for (const fn of p.functions) {
    if (!isContract(fn) || !writable(fn) || fn.kind === "constructor" || guardedByModifier(fn)) continue;
    if (!external(fn) && fn.kind === "function") continue;
    for (const v of valueCalls(p, fn)) {
      if (/^this\b/.test(v.recipient)) continue;
      const rest = p.clean.slice(v.end + 1, fn.end);
      if (!writesState(rest, names)) continue;
      out.push({
        cls: v.kind === "call" ? "reentrancy" : "reentrancy-stipend", fn: fn.name, line: v.line,
        note: v.kind === "call"
          ? `${fn.name}() sends ether with a low-level call and writes state after it`
          : `${fn.name}() sends ether with ${/send/.test(p.clean.slice(v.at, v.end)) ? "send()" : "transfer()"} and writes state after it`,
      });
    }
  }
  return out;
}

function unhandled(p) {
  const out = [];
  for (const fn of p.functions) {
    if (!fn.hasBody) continue;
    const lo = fn.bodyStart;
    const text = p.clean.slice(lo, fn.end + 1);
    const re = /[A-Za-z_][\w.]*(?:\s*\[[^\]]*\])*(?:\s*\([^()]*\))?\s*\.\s*(send|call|delegatecall)\b\s*(\.\s*value\s*\(|\{|\()/g;
    for (let m; (m = re.exec(text));) {
      const at = lo + m.index;
      const { prefix } = around(p, fn, at);
      const pre = prefix.trim();
      // the end of the whole call expression
      let i = lo + m.index + m[0].length - 1, end = -1;
      for (let guard = 0; guard < 4 && i >= 0 && i < p.clean.length; guard++) {
        const close = match(p.clean, i);
        if (close < 0) break;
        end = close;
        const next = /^\s*([({])/.exec(p.clean.slice(close + 1));
        if (!next) break;
        i = close + 1 + next[0].length - 1;
      }
      if (end < 0) continue;
      const after = p.clean.slice(end + 1).match(/^\s*(.)/);
      const line = lineAt(p.clean, at);
      const what = m[1] === "send" ? "send()" : `${m[1]}()`;
      // 1. a bare expression statement: the result is thrown away
      if (!pre && after && after[1] === ";") {
        out.push({ cls: "unhandled", fn: fn.name, line, note: `the bool that ${what} returns in ${fn.name}() is discarded` });
        continue;
      }
      // 2. (bool ok, ) = x.call(...); and `ok` is never read
      const tuple = /^\(\s*bool\s+(\w+)\s*,[^)]*\)\s*=$/.exec(pre) || /^bool\s+(\w+)\s*=$/.exec(pre);
      if (tuple) {
        const rest = p.clean.slice(end + 1, fn.end);
        if (!new RegExp(String.raw`\b${tuple[1]}\b`).test(rest)) {
          out.push({ cls: "unhandled", fn: fn.name, line, note: `${fn.name}() stores the result of ${what} in ${tuple[1]} and never reads it` });
        }
        continue;
      }
      // 3. if (!x.send(v)) { } with nothing in the branch, or a condition that is always true
      const iff = /\bif\s*\(\s*!?\s*\(?\s*$/.exec(pre);
      if (iff) {
        const condOpen = at - (prefix.length - prefix.lastIndexOf("("));
        const ifOpen = p.clean.lastIndexOf("(", at - pre.length + pre.indexOf("("));
        const head = p.clean.lastIndexOf("if", at);
        const cOpen = p.clean.indexOf("(", head);
        const cClose = match(p.clean, cOpen);
        if (cClose < 0) continue;
        const cond = p.clean.slice(cOpen + 1, cClose);
        void condOpen; void ifOpen;
        const tail = p.clean.slice(cClose + 1).match(/^\s*\{/);
        const emptyBranch = tail && /^\s*$/.test(p.clean.slice(cClose + 1 + tail[0].length, match(p.clean, cClose + tail[0].length)));
        const always = /\|\|\s*(?:true\b|(\d+)\s*==\s*\1\b)/.test(cond);
        if (emptyBranch || always) {
          out.push({ cls: "unhandled", fn: fn.name, line, note: always
            ? `${fn.name}() checks ${what} in a condition that is always true`
            : `${fn.name}() checks ${what} and does nothing when it fails` });
        }
      }
    }
  }
  return out;
}

function unprotectedEther(p) {
  const out = [];
  for (const fn of p.functions) {
    if (!isContract(fn) || !callable(fn)) continue;
    const body = fn.body;
    // Per-caller accounting means a withdraw of the caller's own money.
    if (new RegExp(String.raw`\[\s*${SENDER}\s*\]`).test(body)) continue;
    if (CALLER_CHECK.test(body)) continue;
    const params = new Set([...fn.params.matchAll(/([A-Za-z_]\w*)\s*(?:,|$)/g)].map((m) => m[1]));
    for (const v of valueCalls(p, fn)) {
      const toCaller = new RegExp(String.raw`^${SENDER}$|^payable\(${SENDER}\)$`).test(v.recipient);
      const toParam = params.has(v.recipient.replace(/^payable\((\w+)\)$/, "$1"));
      if (!toCaller && !toParam) continue;
      if (/\bmsg\.value\b/.test(v.amount) && toCaller) continue; // a refund of what was just sent
      if (/^0$/.test(v.amount)) continue;
      out.push({ cls: "unprotected-ether", fn: fn.name, line: v.line,
        note: `anyone can call ${fn.name}() and make the contract send ${v.amount || "ether"} to ${toCaller ? "themselves" : v.recipient}` });
    }
  }
  return out;
}

function timestamp(p) {
  const out = [];
  const pre07 = !pragmaIs08(p.pragma) && !/0\.(?:7|8|9)\./.test(p.pragma.replace(/<[^\d]*0\.\d+\.\d+/g, ""));
  const TS = pre07 ? String.raw`(?:block\.timestamp|\bnow\b)` : String.raw`block\.timestamp`;
  for (const fn of p.functions) {
    if (!fn.hasBody) continue;
    const lines = new Map();
    const body = p.clean.slice(fn.bodyStart, fn.end + 1);
    const locals = new Set();
    for (const m of body.matchAll(new RegExp(String.raw`\b(?:uint\d*|int\d*)\s+(\w+)\s*=\s*${TS}\s*;`, "g"))) locals.add(m[1]);
    const names = [TS, ...[...locals].map(esc)].join("|");
    const used = new RegExp(String.raw`(?:${names})\s*(?:[<>]=?|[=!]=|%)|(?:[<>]=?|[=!]=|%)\s*(?:\(\s*)?(?:${names})\b`);
    let off = 0;
    for (const ln of body.split("\n")) {
      if (new RegExp(TS).test(ln) || (locals.size && used.test(ln))) {
        if (used.test(ln)) lines.set(lineAt(p.clean, fn.bodyStart + off), true);
      }
      off += ln.length + 1;
    }
    for (const line of lines.keys()) {
      out.push({ cls: "timestamp", fn: fn.name, line, note: `${fn.name}() compares or reduces the block timestamp, which the block producer chooses within a window` });
    }
  }
  return out;
}

function tod(p) {
  const out = [];
  const names = new Set(stateNames(p));
  const writers = new Map(); // state var -> [{fn, line}]
  for (const fn of p.functions) {
    if (!isContract(fn) || !callable(fn)) continue;
    for (const m of fn.body.matchAll(/(?:^|[^\w.])([A-Za-z_]\w*)\s*=(?!=)\s*([^;]+);/g)) {
      if (!names.has(m[1])) continue;
      if (!/\bmsg\.(?:sender|value)\b/.test(m[2]) && !/^[A-Za-z_]\w*$/.test(m[2].trim())) continue;
      const at = fn.bodyStart + m.index + m[0].indexOf(m[1]);
      (writers.get(m[1]) || writers.set(m[1], []).get(m[1])).push({ fn: fn.name, line: lineAt(p.clean, at) });
    }
  }
  if (!writers.size) return out;
  for (const fn of p.functions) {
    if (!isContract(fn) || !callable(fn)) continue;
    for (const v of valueCalls(p, fn)) {
      const used = [...writers.keys()].filter((n) => v.recipient === n || new RegExp(String.raw`\b${esc(n)}\b`).test(v.amount));
      for (const n of used) {
        const ws = writers.get(n).filter((w) => w.fn !== fn.name);
        if (!ws.length) continue;
        out.push({ cls: "tod", fn: fn.name, line: v.line,
          note: `${fn.name}() pays ${v.recipient === n ? "to" : "an amount from"} ${n}, which ${ws[0].fn}() can change in a transaction mined first` });
        for (const w of ws) out.push({ cls: "tod", fn: w.fn, line: w.line, note: `${w.fn}() changes ${n}, which ${fn.name}() pays from` });
      }
    }
  }
  return out;
}

function overflow(p) {
  const out = [];
  if (pragmaIs08(p.pragma)) return out;
  for (const fn of p.functions) {
    if (!fn.hasBody) continue;
    const body = p.clean.slice(fn.bodyStart, fn.end + 1);
    let off = 0;
    const seen = new Set();
    for (const ln of body.split("\n")) {
      const line = lineAt(p.clean, fn.bodyStart + off);
      off += ln.length + 1;
      if (/\b(?:for|while)\s*\(/.test(ln) || /\.(?:add|sub|mul|div)\s*\(/.test(ln)) continue;
      // An invariant being checked is not arithmetic being trusted.
      if (/^\s*(?:assert|require)\s*\(/.test(ln) && !/-\s*[\w.\[\]]+\s*>=\s*0\s*\)/.test(ln)) continue;
      const compound = /([\w.\]\[]+)\s*(\+=|-=|\*=)\s*([^;]+)/.exec(ln);
      const binary = /([\w.\]\[)]+)\s*([+\-*])\s*([\w.(\[]+)/.exec(ln.replace(/\+\+|--/g, "  "));
      let a, b, op;
      if (compound) [, a, op, b] = compound;
      else if (binary && !/^\s*(?:return\b|emit\b)/.test(ln)) [, a, op, b] = binary;
      else continue;
      if (/^\d+$/.test(a.trim()) && /^\d+$/.test(String(b).trim())) continue;
      if (/\b(?:days|hours|minutes|seconds|weeks|ether|wei|gwei|finney|szabo)\b/.test(ln) && !/[A-Za-z_]\w*\s*\[/.test(ln)) continue;
      const A = esc(a.trim()), B = esc(String(b).trim().replace(/\s*;.*$/, ""));
      /* Bounded: a subtraction whose amount is checked against anything first
         (a burn checks the balance, and the total is never below a balance),
         an addition followed by SafeMath's `c >= a`, a multiplication followed
         by its `c / a == b`. */
      const guard = op.startsWith("-")
        ? new RegExp(String.raw`(?:require|assert)\s*\(\s*[\w.\[\]()]+\s*>=?\s*${B}\b|(?:require|assert)\s*\(\s*${B}\s*<=?|if\s*\(\s*[\w.\[\]()]+\s*<\s*${B}\s*\)`)
        : op.startsWith("*")
          ? new RegExp(String.raw`(?:require|assert)\s*\(\s*(?:${A}\s*==\s*0\s*\|\|\s*)?\w+\s*\/\s*${A}\s*==\s*${B}`)
          : new RegExp(String.raw`(?:require|assert)\s*\(\s*${A}\s*(?:\+\s*${B}\s*)?>=?\s*${A}|(?:require|assert)\s*\(\s*\w+\s*>=?\s*${A}`);
      if (guard.test(body)) continue;
      if (seen.has(line)) continue;
      seen.add(line);
      out.push({ cls: "overflow", fn: fn.name, line, note: `${fn.name}() computes ${a.trim()} ${op.replace("=", "")} ${String(b).trim().slice(0, 40)} without a bound check, in a contract compiled before 0.8` });
    }
  }
  return out;
}

function txOrigin(p) {
  const out = [];
  for (const fn of p.functions) {
    if (!fn.hasBody) continue;
    const body = p.clean.slice(fn.bodyStart, fn.end + 1);
    const re = /tx\.origin\s*(==|!=)\s*([\w.]+(?:\(\s*\))?)|([\w.]+(?:\(\s*\))?)\s*(==|!=)\s*tx\.origin/g;
    for (let m; (m = re.exec(body));) {
      const other = (m[2] || m[3] || "").trim();
      if (/^(?:msg\.sender|_msgSender\(\s*\))$/.test(other)) continue;
      out.push({ cls: "tx-origin", fn: fn.name, line: lineAt(p.clean, fn.bodyStart + m.index),
        note: `${fn.name}() authorises with tx.origin, which a contract the owner calls can borrow` });
    }
  }
  return out;
}

/** Every located instance in one parsed file. */
export function locate(p) {
  const all = [];
  for (const f of [reentrancy, unhandled, unprotectedEther, timestamp, tod, overflow, txOrigin]) {
    try { all.push(...f(p)); } catch (e) { /* a locator that cannot read a file locates nothing there */ }
  }
  const seen = new Set();
  return all.filter((x) => { const k = `${x.cls}|${x.line}`; if (seen.has(k)) return false; seen.add(k); return true; });
}

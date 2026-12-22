/**
 * Detectors that run in this package, next to the downloaded engine.
 *
 * The engine (engine.mjs) is the main set and is downloaded fresh. These few
 * live here because the bench showed the engine missing them on the plainest
 * possible example of each, and a scanner that misses the textbook case of a
 * bug class should not wait for an engine release to stop missing it:
 *
 *   SAFE-0026  low-level call whose success flag is ignored
 *   SAFE-0017  division before multiplication
 *   SAFE-0068  pays out the caller's recorded balance and never debits it
 *
 * They report the engine's own ids, so labels, SARIF rules, the gate and the
 * precision pass treat them exactly like engine findings, and they carry
 * `source: "saferico-cli"` so nobody has to guess where one came from. When
 * the engine already reported the same id for the same function, the local
 * finding is not added: one root cause, one finding.
 */
import { parse, statements, lineAt } from "./solidity.mjs";
import { logicFindings, LOGIC_META, ENGINE_FALLBACK } from "./local-logic.mjs";

const FALLBACK_META = {
  "SAFE-0026": {
    t: "Unchecked Low-Level Call Return Value", s: "high", w: "SWC-104", cwe: "CWE-252",
    d: "The boolean returned by .call/.send/.delegatecall is discarded. A failed call does not revert, so the code carries on as if it succeeded — a payment marked made that never arrived.",
  },
  "SAFE-0068": {
    t: "Duplicate Claim / Claim Without State Update", s: "high", w: "SWC-107", cwe: "CWE-841",
    d: "A claim/redeem function pays out without marking the claim consumed or updating balances, so it can be called repeatedly to drain.",
  },
  "SAFE-0017": {
    t: "Division Before Multiplication Precision Loss", s: "medium", w: "SWC-101", cwe: "CWE-682",
    d: "Integer division truncates. Dividing before multiplying throws the remainder away first and then scales the loss up; small amounts round to zero.",
  },
};

/** Blank inline assembly: its call() returns a value on the stack, not a bool to check. */
function withoutAssembly(fnBody) {
  let out = fnBody;
  for (let m, re = /\bassembly\b\s*(\([^)]*\))?\s*\{/g; (m = re.exec(out));) {
    const open = m.index + m[0].length - 1;
    let d = 0, end = open;
    for (; end < out.length; end++) { if (out[end] === "{") d++; else if (out[end] === "}" && --d === 0) break; }
    out = out.slice(0, m.index) + out.slice(m.index, end + 1).replace(/[^\n]/g, " ") + out.slice(end + 1);
  }
  return out;
}

const LOW_LEVEL = /\.\s*(call|send|delegatecall|staticcall)\s*(\{[^}]*\})?\s*(\.value\s*\([^)]*\)\s*)?(\.gas\s*\([^)]*\)\s*)?\(/;

/** SAFE-0026: the result of a low-level call is thrown away, or captured and never read. */
function uncheckedCalls(p) {
  const hits = [];
  for (const fn of p.functions) {
    if (!fn.hasBody) continue;
    const body = withoutAssembly(fn.body);
    for (const st of statements({ ...fn, body })) {
      const s = st.text.trim();
      const m = LOW_LEVEL.exec(s);
      if (!m) continue;
      const before = s.slice(0, m.index).trim();
      // Handed on: returned, required, asserted, branched on, emitted.
      if (/^(return|require|assert|if|emit|revert)\b/.test(s) || /\b(require|assert|if)\s*\(/.test(before)) continue;
      let detail;
      const lhs = /^(.*?)=\s*[\w.\[\]()\s]*$/.exec(before);
      if (lhs) {
        const target = lhs[1].trim();
        if (/^\(\s*,/.test(target)) {
          detail = `${fn.name}() makes a .${m[1]}() and does not even capture its success flag, so a failed call is treated as a success.`;
        } else {
          const flag = (/^\(?\s*(?:bool\s+)?([A-Za-z_]\w*)/.exec(target) || [])[1];
          if (!flag) continue;
          const rest = body.slice(st.offset - fn.bodyStart + st.text.length);
          if (new RegExp(String.raw`\b${flag}\b`).test(rest)) continue;
          detail = `The success flag \`${flag}\` of a .${m[1]}() in ${fn.name}() is captured and never read, so a failed call is treated as a success.`;
        }
      } else if (/^[\w.\[\]()\s]*$/.test(before)) {
        detail = `The return value of .${m[1]}() in ${fn.name}() is discarded, so a failed call is treated as a success.`;
      } else {
        continue; // part of a larger expression we do not understand: stay quiet
      }
      const lead = st.text.length - st.text.trimStart().length;
      hits.push({ id: "SAFE-0026", fn: fn.name, line: lineAt(p.clean, st.offset + lead), detail });
    }
  }
  return hits;
}

const OPERAND = String.raw`(?:[\w.]+(?:\[[^\]]*\])*(?:\([^()]*\))?)`;
const DIV_THEN_MUL = [
  new RegExp(String.raw`\(\s*${OPERAND}\s*\/\s*${OPERAND}\s*\)\s*\*`),          // (a / b) * c
  new RegExp(String.raw`(?:^|[^\w.)\]*/])${OPERAND}\s*\/\s*${OPERAND}\s*\*\s*[\w(]`), // a / b * c
];

/** SAFE-0017: a quotient multiplied afterwards — in one expression, or via a local. */
function divideBeforeMultiply(p) {
  const hits = [];
  for (const fn of p.functions) {
    if (!fn.hasBody) continue;
    const body = withoutAssembly(fn.body);
    const sts = statements({ ...fn, body });
    let found = null;
    for (const st of sts) {
      const s = st.text;
      if (/mulDiv|FullMath|\bunchecked\b/.test(s)) continue;
      if (DIV_THEN_MUL.some((re) => re.test(s))) { found = { st, how: "in one expression" }; break; }
    }
    if (!found) {
      // q = a / b;  …  q * c
      for (let i = 0; i < sts.length && !found; i++) {
        const m = /(?:^|\s)(?:uint\d*\s+|int\d*\s+)?([A-Za-z_]\w*)\s*=\s*([^;=]+)$/.exec(sts[i].text.trim());
        if (!m || !/[\w)\]]\s*\/\s*[\w(]/.test(m[2]) || /\*/.test(m[2]) || /mulDiv/.test(m[2])) continue;
        const q = m[1];
        for (const later of sts.slice(i + 1, i + 12)) {
          if (new RegExp(String.raw`(?:\b${q}\s*\*(?!=)|\*\s*${q}\b)`).test(later.text)) { found = { st: later, how: `through \`${q}\`` }; break; }
          if (new RegExp(String.raw`\b${q}\s*=(?!=)`).test(later.text)) break;
        }
      }
    }
    if (found) {
      hits.push({
        id: "SAFE-0017", fn: fn.name, line: lineAt(p.clean, found.st.offset + (found.st.text.length - found.st.text.trimStart().length)),
        detail: `${fn.name}() divides and then multiplies the quotient (${found.how}); the remainder is lost before it is scaled. Multiply first, or use mulDiv.`,
      });
    }
  }
  return hits;
}

/**
 * SAFE-0068: ether or tokens sent in the amount of `book[msg.sender]`, in a
 * function that never writes `book` at all. Narrow on purpose — the amount
 * must BE the caller's entry, read straight from a state mapping — because the
 * broad version ("pays without a flag") is the engine's SAFE-0249, and that
 * one fires on every withdraw that burns shares instead of setting a flag.
 */
function payWithoutDebit(p) {
  const hits = [];
  const maps = new Set(p.stateVars.filter((v) => /^mapping/.test(v.type)).map((v) => v.name));
  if (!maps.size) return hits;
  const SENDER = String.raw`(?:msg\.sender|_msgSender\(\s*\))`;
  for (const fn of p.functions) {
    if (!fn.hasBody || fn.visibility === "internal" || fn.visibility === "private") continue;
    if (fn.mutability === "view" || fn.mutability === "pure") continue;
    const body = withoutAssembly(fn.body);
    for (const book of maps) {
      const amount = String.raw`${book}\s*\[\s*${SENDER}\s*\]`;
      const pays = new RegExp(String.raw`\.\s*(?:transfer|send)\s*\(\s*${amount}\s*\)|\.call\s*\{\s*value\s*:\s*${amount}\s*\}|\.call\.value\s*\(\s*${amount}\s*\)|\.\s*(?:safeTransfer|transfer)\s*\(\s*${SENDER}\s*,\s*${amount}\s*\)`);
      const m = pays.exec(body);
      if (!m) continue;
      const writes = new RegExp(String.raw`\b${book}\s*\[[^\]]*\]\s*(?:=(?!=)|\+=|-=|\+\+|--)|\bdelete\s+${book}\b|--\s*${book}\b`);
      if (writes.test(body)) continue;
      hits.push({
        id: "SAFE-0068", fn: fn.name, line: lineAt(p.clean, fn.bodyStart + m.index),
        detail: `${fn.name}() pays out ${book}[msg.sender] and never reduces or clears ${book}, so the same balance can be paid again on every call.`,
      });
      break;
    }
  }
  return hits;
}

/**
 * Local findings for one file, in the shape analyzeSource emits.
 * @param {string} source
 * @param {{db?: object}} [opts]  the engine's vulnerability database, for titles
 */
export function localFindings(source, { db = null, label = "source.sol" } = {}) {
  let p;
  try { p = parse(source); } catch (e) { return []; }
  const raw = [...uncheckedCalls(p), ...divideBeforeMultiply(p), ...payWithoutDebit(p), ...logicFindings(p)];
  return raw.map((h) => {
    const meta = (db && db[h.id]) || FALLBACK_META[h.id] || LOGIC_META[h.id] || ENGINE_FALLBACK[h.id];
    return {
      id: h.id, sev: meta.s, title: meta.t, file: label, line: h.line,
      detail: h.detail, description: meta.d || "", swc: meta.w || null, cwe: meta.cwe || null,
      fn: h.fn, source: "saferico-cli",
    };
  });
}

export const LOCAL_IDS = [...Object.keys(FALLBACK_META), ...Object.keys(LOGIC_META),
  "SAFE-0006", "SAFE-0037", "SAFE-0244", "SAFE-0252", "SAFE-0057", "SAFE-0005", "SAFE-0002", "SAFE-0016",
  "SAFE-0001", "SAFE-0007", "SAFE-0026", "SAFE-0065", "SFC-0003"];
export { LOGIC_META };

/**
 * Just enough Solidity structure to argue with a finding.
 *
 * This is not a compiler and does not pretend to be one. It finds contracts,
 * functions, modifiers and state variables by brace matching over source with
 * comments and string literals blanked out, which is the level of structure
 * the precision pass and the local detectors need: "which function is this",
 * "what does its header say", "what is in its body".
 *
 * Blanking keeps every offset and every newline where it was, so a position in
 * the stripped text is the same position — and the same line — in the file.
 */

/** Replace comments and string literals with spaces, keeping offsets and newlines. */
export function strip(src) {
  const s = String(src || "");
  let out = "";
  let i = 0;
  const blank = (t) => t.replace(/[^\n]/g, " ");
  while (i < s.length) {
    const c = s[i], n = s[i + 1];
    if (c === "/" && n === "/") {
      const j = s.indexOf("\n", i);
      const end = j < 0 ? s.length : j;
      out += blank(s.slice(i, end)); i = end; continue;
    }
    if (c === "/" && n === "*") {
      const j = s.indexOf("*/", i + 2);
      const end = j < 0 ? s.length : j + 2;
      out += blank(s.slice(i, end)); i = end; continue;
    }
    if (c === '"' || c === "'") {
      let j = i + 1;
      while (j < s.length && s[j] !== c && s[j] !== "\n") { if (s[j] === "\\") j++; j++; }
      // Keep the quotes so `""` is still visibly an argument; blank the content.
      out += c + blank(s.slice(i + 1, j)) + (s[j] === c ? c : "");
      i = s[j] === c ? j + 1 : j; continue;
    }
    out += c; i++;
  }
  return out;
}

/** Index of the bracket matching the one at `open`, or -1. */
export function match(text, open) {
  const o = text[open];
  const close = o === "{" ? "}" : o === "(" ? ")" : o === "[" ? "]" : null;
  if (!close) return -1;
  let depth = 0;
  for (let i = open; i < text.length; i++) {
    if (text[i] === o) depth++;
    else if (text[i] === close && --depth === 0) return i;
  }
  return -1;
}

export const lineAt = (text, offset) => text.slice(0, offset).split("\n").length;

const KEYWORDS = new Set([
  "external", "public", "internal", "private", "view", "pure", "payable", "nonpayable",
  "virtual", "override", "returns", "constant", "memory", "storage", "calldata",
]);

/**
 * Parse one file.
 * @returns {{src, clean, pragma, units, functions, modifiers}}
 */
export function parse(src) {
  const clean = strip(src);
  const pragma = (/pragma\s+solidity\s+([^;]+);/.exec(clean) || [])[1] || "";

  const units = [];
  const unitRe = /\b(abstract\s+contract|contract|library|interface)\s+([A-Za-z_]\w*)([^{;]*)\{/g;
  for (let m; (m = unitRe.exec(clean));) {
    const open = m.index + m[0].length - 1;
    const end = match(clean, open);
    if (end < 0) continue;
    const kind = m[1].startsWith("abstract") ? "abstract" : m[1];
    const parents = (/\bis\s+([^{]+)/.exec(m[3]) || [])[1];
    units.push({
      kind, name: m[2], start: m.index, open, end,
      parents: parents ? parents.split(",").map((p) => p.trim().split(/[\s(]/)[0]).filter(Boolean) : [],
      line: lineAt(clean, m.index),
    });
    unitRe.lastIndex = open + 1; // nested units do not exist, but do not skip past the body either
  }
  const unitOf = (off) => units.find((u) => off > u.open && off < u.end) || null;

  const functions = [];
  const modifiers = [];
  const fnRe = /\b(function\s+([A-Za-z_]\w*)|constructor|receive|fallback|modifier\s+([A-Za-z_]\w*))\s*\(/g;
  for (let m; (m = fnRe.exec(clean));) {
    const pOpen = m.index + m[0].length - 1;
    const pClose = match(clean, pOpen);
    if (pClose < 0) continue;
    // Header: from ")" to the first "{" or ";" at depth 0 (returns(...) has parens).
    let i = pClose + 1, depth = 0;
    for (; i < clean.length; i++) {
      const c = clean[i];
      if (c === "(") depth++;
      else if (c === ")") depth--;
      else if (depth === 0 && (c === "{" || c === ";")) break;
    }
    const header = clean.slice(pClose + 1, i);
    const hasBody = clean[i] === "{";
    const end = hasBody ? match(clean, i) : i;
    const isModifier = m[1].startsWith("modifier");
    const name = m[2] || m[3] || m[1];
    const unit = unitOf(m.index);
    const vis = (/\b(external|public|internal|private)\b/.exec(header) || [])[1]
      || (isModifier ? "internal" : unit && unit.kind === "library" ? "internal" : "public");
    const mods = [];
    const headerNoReturns = header.replace(/\breturns\s*\([^)]*\)/, " ").replace(/override\s*\([^)]*\)/, " override ");
    for (const t of headerNoReturns.matchAll(/\b([A-Za-z_]\w*)\s*(\([^)]*\))?/g)) {
      if (!KEYWORDS.has(t[1])) mods.push(t[1]);
    }
    const rec = {
      name, isModifier,
      kind: isModifier ? "modifier" : m[1].startsWith("function") ? "function" : m[1],
      params: clean.slice(pOpen + 1, pClose),
      header, visibility: vis,
      mutability: (/\b(view|pure|payable)\b/.exec(header) || [])[1] || "nonpayable",
      modifiers: mods,
      hasBody,
      body: hasBody && end > i ? clean.slice(i, end + 1) : "",
      bodyStart: hasBody ? i : -1,
      start: m.index, end,
      line: lineAt(clean, m.index),
      unit: unit ? unit.name : null,
      unitKind: unit ? unit.kind : null,
    };
    (isModifier ? modifiers : functions).push(rec);
    if (hasBody && end > i) fnRe.lastIndex = end; // skip the body: nothing is declared inside it
  }

  // State variables: statements at contract depth that are not functions/events/etc.
  const stateVars = [];
  for (const u of units) {
    if (u.kind === "interface") continue;
    let body = clean.slice(u.open + 1, u.end);
    // Blank nested blocks (functions, structs, modifiers) so only top-level statements remain.
    let flat = "";
    for (let k = 0, d = 0; k < body.length; k++) {
      const c = body[k];
      if (c === "{") { d++; flat += " "; continue; }
      if (c === "}") { d--; flat += ";"; continue; }
      flat += d > 0 ? (c === "\n" ? "\n" : " ") : c;
    }
    for (const st of flat.split(";")) {
      const t = st.trim().replace(/\s+/g, " ");
      if (!t || /^(function|modifier|event|error|struct|enum|using|constructor|receive|fallback|type)\b/.test(t)) continue;
      if (/\b(constant|immutable)\b/.test(t)) continue;
      const mm = /^(mapping\s*\(.*\)|[A-Za-z_][\w.]*(?:\s+payable)?(\s*\[[^\]]*\])*)\s+(?:(?:public|private|internal|override|transient)\s+)*([A-Za-z_]\w*)\s*(=.*)?$/.exec(t);
      if (mm) stateVars.push({ unit: u.name, type: mm[1], name: mm[3] });
    }
  }

  return { src: String(src || ""), clean, pragma, units, functions, modifiers, stateVars };
}

/** Does the pragma rule out every compiler below 0.8? */
export function pragmaIs08(pragma) {
  const p = String(pragma || "").replace(/\s+/g, "");
  if (!p) return false;
  // Any lower bound at 0.8+ with no alternative below it.
  const parts = p.split("||");
  return parts.every((part) => {
    const m = /(\^|>=|>|=)?0\.(\d+)\.(\d+)/.exec(part);
    if (!m) return false;
    const minor = Number(m[2]);
    if (m[1] === ">" ) return minor >= 7 && (minor >= 8 || Number(m[3]) >= 99);
    return minor >= 8;
  });
}

/**
 * Statements of a body, nested blocks included, each with its offset in the file.
 *
 * `{` opens a block after `)`, `else`, `do`, `try`, `unchecked` or at the start
 * of a statement; after a name (`x.call{value: v}`, `new C{salt: s}`) it is an
 * option list inside an expression and must not split the statement.
 */
export function statements(fn) {
  if (!fn || !fn.hasBody) return [];
  const out = [];
  const b = fn.body;
  let start = 1, paren = 0;
  for (let i = 1; i < b.length - 1; i++) {
    const c = b[i];
    if (c === "(" || c === "[") paren++;
    else if (c === ")" || c === "]") paren--;
    else if (c === "{") {
      const prev = b.slice(start, i).replace(/\s+$/, "");
      const word = (/([A-Za-z_]\w*)$/.exec(prev) || [])[1];
      const option = word && !/^(else|do|try|unchecked|assembly|catch|returns)$/.test(word) && !/\)\s*$/.test(prev);
      if (option || paren > 0) { paren++; continue; }
      start = i + 1;
    } else if (c === "}") {
      if (paren > 0) { paren--; continue; }
      start = i + 1;
    } else if (c === ";" && paren === 0) {
      out.push({ text: b.slice(start, i), offset: fn.bodyStart + start });
      start = i + 1;
    }
  }
  return out;
}

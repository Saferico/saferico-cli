/**
 * The LOCAL MCP server — the one that can actually run the full audit.
 *
 * Remote MCP (https://saferico.com/mcp) carries the lightweight reads, because
 * an edge request gets 10ms of CPU. This one runs in a Node process on the
 * developer's own machine, where the CPU is free and the source is already
 * present — so it exposes the 201 detectors themselves. That difference is the
 * entire reason both exist, and neither should grow into the other.
 *
 * Transport: stdio, newline-delimited JSON-RPC, exactly as the stdio binding
 * defines it. Both protocol eras are served — the modern per-request one and
 * the older `initialize` handshake that today's shipped clients still use.
 *
 * ⚠️ stdout carries protocol messages and NOTHING else. A stray console.log
 * here corrupts the stream and the client disconnects with a parse error that
 * points at the wrong thing entirely. Diagnostics go to stderr.
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { scanPath, scanSource, engineInfo } from "./index.mjs";
import { loadEngine } from "./engine.mjs";
import { SEVERITIES } from "./gate.mjs";

/* Read from package.json rather than repeated here. The literal had already
   drifted: the package said 1.0.1 while every `initialize` reply still
   announced 1.0.0, so a client logging the server version reported a release
   that was two bug fixes behind the one it was talking to. */
const PKG_VERSION = (() => {
  try {
    const here = path.dirname(fileURLToPath(import.meta.url));
    return JSON.parse(fs.readFileSync(path.join(here, "..", "package.json"), "utf8")).version || "0.0.0";
  } catch { return "0.0.0"; }
})();

/** Must match src/mcp.js — scripts/agentqa.mjs asserts that it does. */
export const PROTOCOL_VERSIONS = ["2026-07-28", "2025-11-25", "2025-06-18", "2025-03-26"];
export const LATEST_PROTOCOL = PROTOCOL_VERSIONS[0];

const SERVER_INFO = { name: "saferico-local", title: "SaferICO (local)", version: PKG_VERSION };

const INSTRUCTIONS =
  "Runs the SaferICO Solidity audit ON THIS MACHINE. scan_path audits a directory of .sol files; " +
  "scan_source audits a string of Solidity. Source code is never uploaded — the detectors are downloaded " +
  "and executed locally. Pin engineVersion for a reproducible result.";

/* Derived, never re-typed. The hand-written copy left out "info" — the
   strictest gate the product actually implements (gate.mjs lists it, the CLI
   accepts it, action.yml documents it) — so an agent asking for it was told the
   setting does not exist. */
const SEVERITY_ENUM = [...SEVERITIES, "none"];

/* ------------------------------- tools -------------------------------- */

const TOOLS = [
  {
    name: "scan_path",
    title: "Scan a directory",
    description:
      "Audit every Solidity file under a local path with the full detector engine. Returns counts per severity, " +
      "the findings with file and line, an average score, and a pass/fail gate. Nothing is uploaded.",
    inputSchema: {
      type: "object",
      properties: {
        path: { type: "string", description: "Directory or .sol file to audit. Relative paths resolve against the server's working directory." },
        failOn: { type: "string", enum: SEVERITY_ENUM, description: "Worst severity still allowed to pass. Default: high." },
        engineVersion: { type: "string", description: "Pin an engine version for a reproducible scan. Default: latest." },
        maxFiles: { type: "integer", description: "Stop after this many files. Default: 400." },
      },
      required: ["path"],
      additionalProperties: false,
    },
  },
  {
    name: "scan_source",
    title: "Scan Solidity source",
    description:
      "Audit a string of Solidity with the full detector engine — for code that is being written or reviewed " +
      "rather than stored in a file. Nothing is uploaded.",
    inputSchema: {
      type: "object",
      properties: {
        source: { type: "string", description: "The Solidity source to audit." },
        label: { type: "string", description: "A name for the source in the report. Default: source.sol." },
        failOn: { type: "string", enum: SEVERITY_ENUM, description: "Worst severity still allowed to pass. Default: high." },
        engineVersion: { type: "string", description: "Pin an engine version. Default: latest." },
      },
      required: ["source"],
      additionalProperties: false,
    },
  },
  {
    name: "engine_info",
    title: "Engine versions",
    description: "List the published detector-engine versions and which one is current. Use a version with engineVersion to make a scan reproducible.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
];

/* ----------------------------- execution ------------------------------ */

/** One loaded engine per version, for the life of the process. Downloading and
 *  verifying 330 KB on every call would make an agent's second question slower
 *  than its first for no reason. */
const engines = new Map();
async function engineFor(version, origin) {
  const key = `${origin}::${version || "latest"}`;
  if (!engines.has(key)) engines.set(key, loadEngine({ version, origin, onLog: (m) => process.stderr.write(`[saferico] ${m}\n`) }));
  try { return await engines.get(key); }
  catch (e) { engines.delete(key); throw e; }
}

/**
 * Enforce the schema the tool already publishes.
 *
 * The schemas said `additionalProperties: false` and gave `failOn` an enum, and
 * nothing read either. `failOn: "catastrophic"` was accepted, reached a gate
 * that did not recognise it, and came back `verdict: "pass"` on a contract with
 * five criticals — the agent asked for the strictest gate it could imagine and
 * was told the code was fine. A declared constraint that is not enforced is
 * worse than an undeclared one, because the caller has been told it is safe.
 *
 * Deliberately small: the three schemas here use string / integer / enum /
 * required / additionalProperties and nothing else, and a general-purpose
 * validator would be a dependency on a machine that is being audited.
 */
function validateArgs(tool, args) {
  const schema = tool.inputSchema || {};
  const props = schema.properties || {};
  const a = args === undefined || args === null ? {} : args;

  if (typeof a !== "object" || Array.isArray(a)) throw new Error(`${tool.name}: arguments must be an object.`);

  if (schema.additionalProperties === false) {
    const unknown = Object.keys(a).filter((k) => !Object.prototype.hasOwnProperty.call(props, k));
    if (unknown.length) {
      throw new Error(
        `${tool.name}: unknown argument${unknown.length > 1 ? "s" : ""} ${unknown.map((u) => `"${u.slice(0, 40)}"`).join(", ")}. ` +
        `Accepted: ${Object.keys(props).join(", ") || "(none)"}.`);
    }
  }

  for (const key of schema.required || []) {
    const v = a[key];
    if (v === undefined || v === null || (typeof v === "string" && !v.trim())) {
      throw new Error(`${tool.name}: "${key}" is required.`);
    }
  }

  for (const [key, spec] of Object.entries(props)) {
    if (!Object.prototype.hasOwnProperty.call(a, key) || a[key] === undefined) continue;
    const v = a[key];
    if (spec.type === "string" && typeof v !== "string") throw new Error(`${tool.name}: "${key}" must be a string.`);
    if (spec.type === "integer" && !Number.isInteger(v)) throw new Error(`${tool.name}: "${key}" must be an integer.`);
    if (Array.isArray(spec.enum) && !spec.enum.includes(v)) {
      throw new Error(`${tool.name}: "${key}" must be one of ${spec.enum.join(", ")} — got ${JSON.stringify(String(v).slice(0, 40))}.`);
    }
  }
  return a;
}

async function callTool(name, args, ctx) {
  const tool = TOOLS.find((t) => t.name === name);
  if (!tool) throw new Error(`Unknown tool: ${name}`);
  const a = validateArgs(tool, args);

  if (name === "engine_info") return engineInfo({ origin: ctx.origin });

  if (name === "scan_path") {
    /* The CLI checks both of these (bin/saferico.mjs) and this path did not,
       which mattered more here than there: a person who mistypes a directory
       reads "No such path" on their terminal, but an agent that mistypes one
       got counts of zero, `verdict: "pass"`, and reported the contract clean.
       An audit of nothing must never be indistinguishable from a clean audit. */
    const abs = path.resolve(a.path);
    if (!fs.existsSync(abs)) throw new Error(`No such path: ${a.path}`);
    const stat = fs.statSync(abs);
    if (!stat.isDirectory() && !abs.endsWith(".sol")) {
      throw new Error(`Not a directory or a .sol file: ${a.path}`);
    }
    if (a.maxFiles !== undefined && a.maxFiles < 1) {
      throw new Error(`maxFiles must be at least 1 — got ${a.maxFiles}, which would audit nothing and report a pass.`);
    }
    const engine = await engineFor(a.engineVersion || ctx.engineVersion, ctx.origin);
    return scanPath(abs, {
      failOn: a.failOn || "high",
      maxFiles: Number.isInteger(a.maxFiles) ? a.maxFiles : 400,
      origin: ctx.origin, engine,
      /* The team's own reviewed-finding comments, ignore file and baseline
         apply to an agent's scan exactly as to the CLI's: the agent should
         not re-open what a person already closed, with a reason. */
      suppress: true,
    });
  }

  if (name === "scan_source") {
    const engine = await engineFor(a.engineVersion || ctx.engineVersion, ctx.origin);
    return scanSource(a.source, {
      failOn: a.failOn || "high",
      label: typeof a.label === "string" && a.label ? a.label : "source.sol",
      origin: ctx.origin, engine,
    });
  }

  throw new Error(`Unknown tool: ${name}`);
}

/* ------------------------------ protocol ------------------------------ */

export async function handleMessage(msg, ctx) {
  const envelope = msg && typeof msg === "object" && !Array.isArray(msg) ? msg : {};
  const id = Object.prototype.hasOwnProperty.call(envelope, "id") ? envelope.id : undefined;
  const method = envelope.method;
  const params = envelope.params && typeof envelope.params === "object" ? envelope.params : {};

  // Notifications get no reply at all — answering one is a protocol violation.
  if (id === undefined) return null;

  const ok = (result) => ({ jsonrpc: "2.0", id, result });
  const fail = (code, message) => ({ jsonrpc: "2.0", id, error: { code, message } });

  /* A message with no `method` is a malformed Request, not a request for a
     method that happens to be missing. It used to answer -32601 "Unknown
     method: undefined", which sends a client looking for a method it never
     sent. -32600 is the code that says "your envelope is wrong". */
  if (typeof method !== "string" || !method) {
    return fail(-32600, "Invalid Request: `method` must be a string.");
  }
  if (Object.prototype.hasOwnProperty.call(envelope, "jsonrpc") && envelope.jsonrpc !== "2.0") {
    return fail(-32600, `Invalid Request: jsonrpc must be "2.0".`);
  }

  switch (method) {
    case "initialize": {
      const asked = params.protocolVersion;
      return ok({
        protocolVersion: PROTOCOL_VERSIONS.includes(asked) ? asked : LATEST_PROTOCOL,
        capabilities: { tools: { listChanged: false } },
        serverInfo: SERVER_INFO,
        instructions: INSTRUCTIONS,
      });
    }
    case "ping": return ok({});
    case "tools/list": return ok({ tools: TOOLS });
    case "resources/list":
    case "resources/templates/list":
    case "prompts/list":
      return fail(-32601, `This server offers tools only (${method} is not implemented).`);
    case "tools/call": {
      const name = params.name;
      if (!TOOLS.some((t) => t.name === name)) return fail(-32602, `Unknown tool: ${String(name).slice(0, 64)}`);
      try {
        const result = await callTool(name, params.arguments, ctx);
        return ok({
          content: [{ type: "text", text: JSON.stringify(result, null, 2) }],
          structuredContent: result,
          isError: false,
        });
      } catch (e) {
        // A tool that could not run is reported to the model, not to the
        // transport: it must be able to read the reason and try something else.
        const message = (e && e.message) || String(e);
        return ok({
          content: [{ type: "text", text: message }],
          structuredContent: { ok: false, error: "tool-failed", detail: message },
          isError: true,
        });
      }
    }
    default:
      return fail(-32601, `Unknown method: ${String(method).slice(0, 64)}`);
  }
}

/** Read newline-delimited JSON-RPC from stdin, write replies to stdout. */
export async function serve(ctx = {}) {
  const context = { origin: ctx.origin || "https://saferico.com", engineVersion: ctx.engineVersion || "latest" };
  process.stderr.write(`[saferico] local MCP server ready — ${TOOLS.length} tools, nothing is uploaded\n`);

  let buffer = "";
  let inflight = 0;
  let writes = Promise.resolve();
  process.stdin.setEncoding("utf8");

  for await (const chunk of process.stdin) {
    buffer += chunk;
    let nl;
    while ((nl = buffer.indexOf("\n")) >= 0) {
      const line = buffer.slice(0, nl).trim();
      buffer = buffer.slice(nl + 1);
      if (!line) continue;

      let msg;
      try { msg = JSON.parse(line); }
      catch (e) {
        process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } }) + "\n");
        continue;
      }

      /* Dispatched, NOT awaited.
       *
       * Awaiting here stopped stdin being drained, so a `ping` queued behind a
       * scan of a 400-file monorepo was not even parsed until the scan
       * finished — and clients that ping on a timer conclude the server is
       * dead and tear the connection down. The tool that takes longest was the
       * one most likely to be killed halfway through.
       *
       * JSON-RPC carries the id on every reply, so replies may return in any
       * order; that is what the id is for. Ordering the WRITES is still worth
       * it, though: two concurrent replies must not interleave on one stdout,
       * so each write is chained onto the last. */
      inflight++;
      handleMessage(msg, context)
        .catch((e) => {
          process.stderr.write(`[saferico] ${(e && e.stack) || e}\n`);
          return { jsonrpc: "2.0", id: msg && msg.id !== undefined ? msg.id : null,
                   error: { code: -32603, message: "Internal error" } };
        })
        .then((reply) => {
          if (reply) writes = writes.then(() => new Promise((res) => {
            process.stdout.write(JSON.stringify(reply) + "\n", () => res());
          }));
        })
        .finally(() => { inflight--; });
    }
  }

  /* stdin has closed. Anything still running has a caller waiting for an
     answer, so drain before the process is allowed to end. */
  while (inflight > 0) await new Promise((r) => setTimeout(r, 25));
  await writes;
}

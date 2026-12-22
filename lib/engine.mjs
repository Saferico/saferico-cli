/**
 * Getting the detector engine, and proving it is the one we asked for.
 *
 * The engine is two public files served by saferico.com. This downloads them,
 * checks each against the sha-256 in the published manifest, and evaluates them
 * in a vm context whose global IS the sandbox — the same shape a browser gives
 * them, which is why a local result matches the website's exactly.
 *
 * WHY THE HASH CHECK MATTERS MORE HERE THAN IT LOOKS
 * This is a security tool that downloads code and runs it. Without verification,
 * "the scanner said it was clean" would rest on whatever the network handed
 * back. With it, a pinned version is reproducible AND tamper-evident: same
 * version, same bytes, same findings — or a loud refusal.
 */
import vm from "node:vm";
import crypto from "node:crypto";

export const DEFAULT_ORIGIN = "https://saferico.com";

const sha256 = (s) => crypto.createHash("sha256").update(s, "utf8").digest("hex");

/*
 * Three attempts, then give up. Not more, and never a loop without a bound.
 *
 * This runs in CI, on every commit, often on several runners at once. The first
 * version had one attempt and no timeout, and the CI matrix duly went red on
 * one Node version out of three in a single run while the other two passed and
 * the same command passed locally — the signature of one request losing a race,
 * not of broken code. A scanner that fails a build on network noise is a
 * scanner a team switches off, which costs more than the blip did.
 *
 * Retry only what retrying can fix: a connection that never opened, a timeout,
 * a 429, a 5xx. A 404 means the pinned version does not exist and no amount of
 * asking again will conjure it, so those fail on the first answer. And a
 * timeout per attempt, because the failure mode that hurts most in CI is not an
 * error — it is a socket that hangs until the job's own clock runs out.
 */
/* 403 is in this list and it does not belong to the same family as the others.
 *
 * Nothing this CLI downloads is authenticated — the engine, the manifest and
 * the database are public static files. A 403 on them is never "you may not
 * have this"; it is an edge filter in front of the origin deciding the REQUEST
 * looks automated. In CI it does look automated: a datacenter IP, no browser
 * fingerprint, no cookies.
 *
 * MEASURED, on this package's own CI: node 18 and node 20 fetched the manifest
 * in the same run, in the same second, while node 22 got
 *
 *   http=403  ip=104.21.82.68  dns=0.0005s  tls=0.028s  total=0.060s
 *
 * — DNS instant, TLS complete, 5,399 bytes of HTML back. Three runners, three
 * addresses, two allowed and one refused. A verdict that differs between two
 * identical requests seconds apart is a SCORE, not a rule, and a score is worth
 * asking again about. Three attempts, then it gives up and says what happened.
 */
const RETRY_STATUS = new Set([403, 408, 425, 429, 500, 502, 503, 504]);
const ATTEMPTS = 3;
const TIMEOUT_MS = 20000;

/**
 * The real reason a fetch failed, which is NEVER in `error.message`.
 *
 * ⚠️ THIS HID A CI FAILURE FOR THREE ROUNDS. `fetch` rejects with a TypeError
 * whose message is the literal string "fetch failed" — for a refused
 * connection, a DNS miss, an expired certificate, a proxy, a reset socket, all
 * of them. The reason is one level down, in `.cause`:
 *
 *   e.message           "fetch failed"
 *   e.cause.code        "ENOTFOUND" / "ECONNRESET" / "UND_ERR_CONNECT_TIMEOUT"
 *
 * Reporting only the message meant the node-22 leg of this package's own CI
 * said "Could not reach … : fetch failed" on every red run, and three attempts
 * at diagnosing it had nothing to work from. It is worse for a user: someone
 * behind a corporate proxy or a TLS-inspecting firewall gets a security
 * scanner that says only that it did not work.
 *
 * The chain is walked because undici nests: TypeError → Error(ECONNRESET), and
 * a certificate failure nests deeper still. Bounded, de-duplicated, and it
 * falls back to the message when there is no cause at all.
 */
function reason(e) {
  const parts = [];
  for (let cur = e, depth = 0; cur && depth < 5; cur = cur.cause, depth++) {
    const bit = [cur.code, cur.name === "Error" ? null : cur.name, cur.message]
      .filter(Boolean).join(" ");
    if (bit && !parts.includes(bit)) parts.push(bit);
  }
  return parts.join(" ← ") || String(e);
}

async function getText(url, what) {
  let last = "";
  for (let attempt = 1; attempt <= ATTEMPTS; attempt++) {
    let res;
    try {
      res = await fetch(url, {
        headers: { "User-Agent": "saferico-cli" },
        signal: AbortSignal.timeout(TIMEOUT_MS),
      });
    } catch (e) {
      last = e && e.name === "TimeoutError"
        ? `no answer within ${TIMEOUT_MS / 1000}s`
        : reason(e);
      if (attempt < ATTEMPTS) { await sleep(attempt * 750); continue; }
      throw new Error(`Could not reach ${url} to download the ${what} after ${ATTEMPTS} attempts: ${last}`);
    }
    if (res.ok) return res.text();
    if (RETRY_STATUS.has(res.status) && attempt < ATTEMPTS) {
      last = `HTTP ${res.status}`;
      await sleep(attempt * 750);
      continue;
    }
    const tried = attempt > 1 ? ` after ${attempt} attempts` : "";
    if (res.status === 403) {
      /* Say what it is. "HTTP 403" on a public file sends a user looking for a
         key they do not need and we do not offer. */
      const ray = res.headers.get("cf-ray") || "";
      throw new Error(
        `Could not download the ${what}: the server refused the request with HTTP 403${tried}.\n` +
        `  ${url}\n` +
        `  This file is public and needs no key, so a 403 means a filter in front of it judged\n` +
        `  this request automated — usual on a CI runner or inside a container.\n` +
        (ray ? `  Cloudflare Ray ID: ${ray} (quote this when reporting it)\n` : "") +
        `  Please report it at ${DEFAULT_ORIGIN}/docs — it is our configuration to fix, not yours.`);
    }
    throw new Error(`Could not download the ${what} (HTTP ${res.status} from ${url})${tried}.`);
  }
  throw new Error(`Could not download the ${what} from ${url}: ${last}`);
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/** The published list of engine versions. A static file — no key needed. */
export async function readManifest(origin = DEFAULT_ORIGIN) {
  const txt = await getText(`${origin}/engine/manifest.json`, "engine manifest");
  try { return JSON.parse(txt); }
  catch (e) { throw new Error("The engine manifest is not valid JSON. Report this at " + origin + "/docs"); }
}

/**
 * Resolve a version to its two files.
 *
 * `latest` (the default) follows the manifest's newest entry — which is what
 * most people want, because a scanner is only as good as its newest detector.
 * A pinned version is looked up strictly: an unknown version is an error, never
 * a silent fall back to latest, because a pin that stops pinning is worse than
 * no pin at all.
 */
export async function resolveVersion(version = "latest", origin = DEFAULT_ORIGIN) {
  const manifest = await readManifest(origin);
  const want = !version || version === "latest" ? manifest.latest : version;
  const entry = (manifest.versions || []).find((v) => v.version === want);
  if (!entry) {
    const have = (manifest.versions || []).map((v) => v.version).join(", ") || "none published";
    throw new Error(`Unknown engine version "${want}". Published versions: ${have}`);
  }
  return { entry, manifest };
}

/**
 * Download, verify and load. Returns the analyzer plus what it actually is, so
 * a report can state the engine version it was produced by.
 */
export async function loadEngine({ version = "latest", origin = DEFAULT_ORIGIN, onLog = () => {} } = {}) {
  const { entry } = await resolveVersion(version, origin);
  onLog(`engine ${entry.version} (${entry.createdAt})`);

  const sandbox = { console: { log() {}, warn() {}, error() {} } };
  sandbox.window = sandbox;
  sandbox.globalThis = sandbox;
  sandbox.self = sandbox;
  const ctx = vm.createContext(sandbox);

  for (const key of ["db", "detectors"]) {
    const file = entry.files[key];
    const url = file.url.startsWith("http") ? file.url : origin + file.url;
    const src = await getText(url, key === "db" ? "vulnerability database" : "detectors");

    const got = sha256(src);
    if (got !== file.sha256) {
      throw new Error(
        `The ${key} file does not match the published hash.\n` +
        `  expected ${file.sha256}\n  received ${got}\n` +
        `Refusing to run code that is not the engine version it claims to be.`);
    }
    try {
      vm.runInContext(src, ctx, { filename: url, timeout: 30000 });
    } catch (e) {
      throw new Error(`The ${key} bundle failed to load: ${(e && e.message) || e}`);
    }
  }

  if (!sandbox.SaferICOEngine || typeof sandbox.SaferICOEngine.analyze !== "function") {
    throw new Error("The detector bundle loaded but exposed no analyzer. Please report this at " + origin + "/docs");
  }

  /* ⚠️ TWO DIFFERENT NUMBERS, and they are one character apart in the source.
   *
   * SAFE_DB is the vulnerability DATABASE — 203 classes a contract can lose
   * money to. SAFE_DETECTORS.count is how many CHECKS the engine runs — 201.
   * Reporting the first as "detectors" is the kind of confident wrong number
   * that survives for a year because it looks right. The engine states its own
   * count; read it, and fall back to null rather than guessing. */
  const detectors = sandbox.SAFE_DETECTORS && typeof sandbox.SAFE_DETECTORS.count === "number"
    ? sandbox.SAFE_DETECTORS.count : null;
  const vulnClasses = sandbox.SAFE_DB
    ? (Array.isArray(sandbox.SAFE_DB) ? sandbox.SAFE_DB.length : Object.keys(sandbox.SAFE_DB).length)
    : 0;

  return {
    engine: sandbox.SaferICOEngine,
    version: entry.version, createdAt: entry.createdAt,
    detectors, vulnClasses,
    sha256: { detectors: entry.files.detectors.sha256, db: entry.files.db.sha256 },
    /* The vulnerability database, so findings this package adds itself (lib/local.mjs)
       carry the same title, severity and text as the engine's. Not serialised. */
    db: sandbox.SAFE_DB || null,
  };
}

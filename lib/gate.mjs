/**
 * Severity order and the build gate.
 *
 * ⚠️ This file must agree with upload/sfi-ci.mjs, which is the single-file
 * runner the GitHub Action curls. They are two files on purpose — one has to be
 * fetchable as a single file with no install, the other is an installed package
 * — but "pass" and "fail" must mean the same thing in both, or the same commit
 * would be green in CI and red locally. scripts/agentqa.mjs asserts they agree
 * across a matrix of counts; if you change anything here, that test is the one
 * that tells you the other copy moved.
 */
export const SEVERITIES = ["critical", "high", "medium", "low", "info"];

export const SARIF_LEVEL = { critical: "error", high: "error", medium: "warning", low: "note", info: "note" };

/** Empty counts, in severity order. */
export const zeroCounts = () => ({ critical: 0, high: 0, medium: 0, low: 0, info: 0 });

/**
 * The gate. `failOn` is the WORST severity that is still allowed to pass — a
 * finding at that level or above fails the build.
 */
export function gate(counts, failOn) {
  if (failOn === "none") return { verdict: "pass", reason: "No gate configured (--fail-on none)." };
  const cut = SEVERITIES.indexOf(failOn);
  /* A gate that cannot be applied must not report success. `--fail-on critcal`
     is a typo nobody notices, and the old answer to it was verdict "pass" with
     the reason buried in a field most callers never print — a security gate
     silently disabled by one wrong letter, on every build, forever. Fail
     closed: the build stops and the message says what to fix. */
  if (cut < 0) {
    return {
      verdict: "fail",
      reason: `Unrecognised fail-on value "${failOn}". Expected one of: ${SEVERITIES.join(", ")}, none. `
            + `Refusing to report a pass for a gate that was never applied.`,
    };
  }
  const hits = [];
  for (let i = 0; i <= cut; i++) if (counts[SEVERITIES[i]]) hits.push(`${counts[SEVERITIES[i]]} ${SEVERITIES[i]}`);
  return hits.length
    ? { verdict: "fail", reason: `${hits.join(", ")} — the gate is set at ${failOn} and above.` }
    : { verdict: "pass", reason: `Nothing at ${failOn} or above.` };
}

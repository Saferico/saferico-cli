/**
 * How a finding is matched to a known bug.
 *
 * Datasets label bugs by CLASS; the engine reports SAFE-xxxx ids. A labelled
 * bug counts as caught when the file gets at least one finding, at medium or
 * above, whose id is in that class's list. The lists hold the ids whose
 * description IS that bug, not ids that tend to appear near it — otherwise
 * "floating pragma" on every 0.4 file would count as catching everything.
 *
 * Same lists as the engine's own bench (saferico_saas bench/labels.mjs), plus
 * `precision` for division-before-multiplication, which SmartBugs has no class
 * for.
 */
export const CATEGORY_IDS = {
  reentrancy: ["SAFE-0001", "SAFE-0002", "SAFE-0003", "SAFE-0004", "SAFE-0005", "SAFE-0147", "SAFE-0305", "SFC-0003"],
  access_control: [
    "SAFE-0006", "SAFE-0007", "SAFE-0008", "SAFE-0010", "SAFE-0013", "SAFE-0015",
    "SAFE-0028", "SAFE-0033", "SAFE-0053", "SAFE-0055", "SAFE-0096", "SAFE-0116",
    "SAFE-0117", "SAFE-0227", "SAFE-0233", "SAFE-0246", "SAFE-0095", "SAFE-0142",
    /* Local detectors in this package (lib/local-logic.mjs). SmartBugs files
       arbitrary-storage writes and inverted balance checks under access control. */
    "SFC-0001", "SFC-0002",
  ],
  arithmetic: ["SAFE-0016", "SAFE-0121", "SAFE-0030", "SAFE-0122"],
  unchecked_low_level_calls: ["SAFE-0026", "SAFE-0131", "SAFE-0258", "SAFE-0310", "SAFE-0027", "SAFE-0208"],
  denial_of_service: [
    "SAFE-0037", "SAFE-0038", "SAFE-0080", "SAFE-0098", "SAFE-0124",
    "SAFE-0214", "SAFE-0240", "SAFE-0241", "SAFE-0242", "SAFE-0243", "SAFE-0244",
  ],
  bad_randomness: ["SAFE-0042", "SAFE-0043", "SAFE-0126"],
  front_running: ["SAFE-0057", "SAFE-0050", "SAFE-0109", "SAFE-0252"],
  time_manipulation: ["SAFE-0065", "SAFE-0309", "SAFE-0043"],
  short_addresses: ["SAFE-0089"],
  signatures: ["SAFE-0044", "SAFE-0045", "SAFE-0046", "SAFE-0047", "SAFE-0112", "SAFE-0113", "SAFE-0114", "SAFE-0115"],
  oracle: ["SAFE-0022", "SAFE-0023", "SAFE-0101"],
  delegatecall: ["SAFE-0028", "SAFE-0117"],
  precision: ["SAFE-0017"],
};

/* SmartBugs' "other" class is three unrelated bugs; reported, never scored. */
export const UNSCORED = new Set(["other"]);

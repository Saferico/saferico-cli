# Accuracy: what the scan catches, and how often it is wrong

Reproduce: `npm run bench` (as users get it) and `npm run bench:raw` (the engine
alone). CI runs both on every push and every day, and fails the build if a
labelled bug is lost, SmartBugs recall drops below 95%, a clean fixture gets
more than one high alarm, or criticals come back on audited code.

Engine 2026.12.17, 201 detectors. Measured 2026-12-22 (1.4.0) and 2026-12-23 (1.5.0), on GitHub CI.

## Engine alone → saferico-cli 1.5.0

| Measure | Engine alone | 1.3.0 | 1.4.0 | **1.5.0** |
| --- | --- | --- | --- | --- |
| Fixtures: known bugs caught (medium+) | 20 of 27 | — | 27 of 27 | **27 of 27** |
| Fixtures: high/critical alarms on 15 clean files | 19 | — | 0 | **0** |
| SmartBugs curated: labelled bugs caught (medium+) | 121 of 140 (86%) | 121 of 140 | 138 of 140 | **138 of 140 (99%)** |
| … access control | 12 of 18 | 10 of 18 | 17 of 18 | **17 of 18** |
| … denial of service | 2 of 6 | 2 of 6 | 6 of 6 | **6 of 6** |
| … front-running | 1 of 4 | 1 of 4 | 4 of 4 | **4 of 4** |
| … reentrancy | 29 of 31 | 29 of 31 | 31 of 31 | **31 of 31** |
| … arithmetic | 14 of 15 | 14 of 15 | 15 of 15 | **15 of 15** |
| Audited code: files with a critical | 68 of 184 (37%) | 11 (6%) | 10 (5%) | **6 (3%)** |
| Audited code: files with any high or critical | 94 of 184 (51%) | 20 (11%) | 18 (10%) | **14 (8%)** |
| Safe v1.4.1: critical findings | 36 | 2 | 2 | 2 |
| SolidiFI: injected bugs found, per line (any severity) | 15%* | — | 10% | **97%** |
| SolidiFI: … at medium or above | 15%* | — | 10% | **86%** |

\* The engine alone and 1.4.0 report one finding per class per contract, so
on SolidiFI they point at one of the 27 injected bugs of a type, not all 27.
1.4.0 is below the engine alone here because its precision pass drops the
engine's per-function send()/transfer() reentrancy findings, which SolidiFI
counts as bugs. 1.5.0 lists every instance on its line (`locations`), and
reports those sends at low as SFC-0003. bench/solidifi.mjs has
the per-type table, and COMPARISON.md compares it with Slither from the same
CI run.

The fixture set grew in 1.4.0 (six new vulnerable contracts and their fixed
versions, the `y-` files), so the 1.3.0 column is blank there; on the 21
original fixtures 1.3.0 caught 21 with 4 alarms.

Audited code is OpenZeppelin Contracts v5.0.2, Safe v1.4.1, Uniswap v2 and v3
core and solmate — every high or critical on it is counted as a *likely* false
alarm. Likely, not certain: audited code can still have bugs.

## Read these numbers with this in mind

- **The SmartBugs gain is partly in-sample.** The eleven detectors added in
  1.4.0 (lib/local-logic.mjs) were written after reading the files the engine
  missed. To check they are not just shaped to those files, each was also run
  on a fresh modern contract written for the bench (the `y-` fixtures, Solidity
  0.8) — all six caught — and on the fixed version of each — none flagged —
  and on the 184 audited files, where they added no high or critical finding.
  That is evidence of generalising, not proof: the `y-` files were written by
  the same authors as the detectors.
- **Zero alarms on the clean fixtures is also partly in-sample.** Three of the
  rules that cleared them (no division → no rounding; a fixed immutable asset
  downgrades fee-on-transfer to medium; a signature check with every guard)
  were written looking at those files. They need evidence in the source to
  fire, so they do not clear a contract that lacks it.
- **Matching on SmartBugs and the fixtures is per file and class**, not per
  line. SolidiFI is per line: a bug counts only when a finding points into it.
- **SolidiFI measures recall, not precision.** Its host contracts are real
  Etherscan code. saferico-cli also points at 309 lines outside the injected
  bugs, and some of those are real issues. The overflow and timestamp locators
  were checked against that list: SafeMath's own `c = a * b`, invariant
  asserts and subtractions bounded by a require are not located.

## Where it still lags — said plainly

- **Two SmartBugs files are still missed.** `short_address_example` is found
  only at low severity (SAFE-0089; the attack is mitigated by modern clients).
  `wallet_02_refund_nosub`'s bug — a refund that never debits — is reported
  by the local SAFE-0068, but SmartBugs labels it access control and the
  bench does not move a detector into a class to make a number go up.
- **What is left on audited code:** Uniswap v3's Oracle and Position
  libraries still carry SAFE-0016 critical. They take storage, so the 1.5.0
  rule for pure math libraries (FullMath, TickMath, v2 Math, UQ112x112, now
  medium) does not cover them. Governor keeps a file-level cross-function
  reentrancy critical; Safe's proxy and ModuleManager keep SAFE-0033
  (Safe relies on a deliberate storage layout the pass cannot prove);
  solmate's ERC4626 keeps a first-depositor critical, which is a real caveat.
- **Timestamp: 82% on SolidiFI.** Most of the rest are deploy-time
  `uint t = block.timestamp;` state initialisers, which this does not flag
  because they decide nothing.
- **The hosted engine is not updated yet.** saferico_saas PR #2 carries this
  package's precision pass, local detectors and locations, and waits for the
  release key to sign the engine version.

## Detail: as users get it


## Fixtures

- Known bugs caught (medium+): **27 of 27**
- High/critical alarms on the 15 clean files: **0**

| File | Expected | Caught | High/critical outside the expected class |
| --- | --- | --- | --- |
| vulnerable/01-reentrancy.sol | reentrancy | yes | 0 |
| vulnerable/02-txorigin.sol | access_control | yes | SAFE-0029 critical |
| vulnerable/03-unchecked-call.sol | unchecked_low_level_calls | yes | SAFE-0001 critical; SAFE-0029 critical |
| vulnerable/04-delegatecall.sol | delegatecall | yes | SAFE-0029 critical; SAFE-0033 critical |
| vulnerable/05-weak-random.sol | bad_randomness|time_manipulation | yes | SAFE-0040 high |
| vulnerable/06-unprotected-mint.sol | access_control | yes | 0 |
| vulnerable/07-unbounded-loop.sol | denial_of_service | yes | SAFE-0040 high |
| vulnerable/08-spot-oracle.sol | oracle | yes | SAFE-0084 high |
| vulnerable/09-selfdestruct.sol | access_control | yes | 0 |
| vulnerable/10-signature-replay.sol | signatures | yes | 0 |
| vulnerable/11-division-order.sol | precision | yes | 0 |
| vulnerable/12-pre08-overflow.sol | arithmetic | yes | 0 |
| vulnerable/x-Claim_SigReplay.sol | signatures | yes | 0 |
| vulnerable/x-Kill_Unprotected.sol | access_control | yes | 0 |
| vulnerable/x-Lending_SpotOracle.sol | oracle | yes | SAFE-0040 high; SAFE-0084 high |
| vulnerable/x-Lottery_WeakRandom.sol | bad_randomness | yes | 0 |
| vulnerable/x-Payout_UncheckedCall.sol | unchecked_low_level_calls | yes | 0 |
| vulnerable/x-Proxy_Delegatecall.sol | delegatecall | yes | SAFE-0029 critical; SAFE-0033 critical |
| vulnerable/x-Token_OpenMint.sol | access_control | yes | 0 |
| vulnerable/x-Vault_Reentrancy.sol | reentrancy | yes | 0 |
| vulnerable/x-Wallet_TxOrigin.sol | access_control | yes | SAFE-0029 critical |
| vulnerable/y-Admin_Unprotected.sol | access_control | yes | 0 |
| vulnerable/y-Auction_PushRefund.sol | denial_of_service | yes | 0 |
| vulnerable/y-Bonus_CrossFunction.sol | reentrancy | yes | 0 |
| vulnerable/y-Bounty_OrderDependence.sol | front_running | yes | 0 |
| vulnerable/y-Registry_GasLoop.sol | denial_of_service | yes | 0 |
| vulnerable/y-Riddle_Preimage.sol | front_running | yes | 0 |
| clean/20-clean-erc20.sol | none | – | 0 |
| clean/21-clean-ownable.sol | none | – | 0 |
| clean/22-clean-vault.sol | none | – | 0 |
| clean/x-Claim_SigReplay.sol | none | – | 0 |
| clean/x-Counter_Unchecked.sol | none | – | 0 |
| clean/x-Payout_UncheckedCall.sol | none | – | 0 |
| clean/x-Token_OpenMint.sol | none | – | 0 |
| clean/x-Vault_Reentrancy.sol | none | – | 0 |
| clean/x-Wallet_TxOrigin.sol | none | – | 0 |
| clean/y-Admin_Unprotected.sol | none | – | 0 |
| clean/y-Auction_PushRefund.sol | none | – | 0 |
| clean/y-Bonus_CrossFunction.sol | none | – | 0 |
| clean/y-Bounty_OrderDependence.sol | none | – | 0 |
| clean/y-Registry_GasLoop.sol | none | – | 0 |
| clean/y-Riddle_Preimage.sol | none | – | 0 |

## SmartBugs curated (labelled)

Caught at medium or above: **138 of 140** (99%).

| Class | Labelled | Caught |
| --- | --- | --- |
| access_control | 18 | 17 (94%) |
| arithmetic | 15 | 15 (100%) |
| bad_randomness | 8 | 8 (100%) |
| denial_of_service | 6 | 6 (100%) |
| front_running | 4 | 4 (100%) |
| reentrancy | 31 | 31 (100%) |
| short_addresses | 1 | 0 (0%) |
| time_manipulation | 5 | 5 (100%) |
| unchecked_low_level_calls | 52 | 52 (100%) |

## Audited code (every high/critical counted as a likely false alarm)

| Corpus | Files | Files with a critical | Files with high+ | Criticals | Highs |
| --- | --- | --- | --- | --- | --- |
| openzeppelin | 109 | 1 (1%) | 6 (6%) | 1 | 6 |
| safe | 27 | 2 (7%) | 5 (19%) | 2 | 6 |
| uniswap-v3-core | 20 | 4 (20%) | 4 (20%) | 4 | 0 |
| uniswap-v2-core | 6 | 2 (33%) | 2 (33%) | 2 | 0 |
| solmate | 22 | 1 (5%) | 1 (5%) | 1 | 0 |

All audited: 10 of 184 files carry a critical (5%).

## Detail: the engine alone


## Fixtures

- Known bugs caught (medium+): **20 of 27**
- High/critical alarms on the 15 clean files: **19**

| File | Expected | Caught | High/critical outside the expected class |
| --- | --- | --- | --- |
| vulnerable/01-reentrancy.sol | reentrancy | yes | SAFE-0249 high |
| vulnerable/02-txorigin.sol | access_control | yes | SAFE-0029 critical |
| vulnerable/03-unchecked-call.sol | unchecked_low_level_calls | **no** | SAFE-0001 critical; SAFE-0029 critical |
| vulnerable/04-delegatecall.sol | delegatecall | yes | SAFE-0029 critical; SAFE-0033 critical; SAFE-0062 high |
| vulnerable/05-weak-random.sol | bad_randomness|time_manipulation | yes | SAFE-0040 high |
| vulnerable/06-unprotected-mint.sol | access_control | yes | SAFE-0067 high |
| vulnerable/07-unbounded-loop.sol | denial_of_service | yes | SAFE-0040 high; SAFE-0067 high; SAFE-0146 high |
| vulnerable/08-spot-oracle.sol | oracle | yes | SAFE-0084 high |
| vulnerable/09-selfdestruct.sol | access_control | yes | 0 |
| vulnerable/10-signature-replay.sol | signatures | yes | 0 |
| vulnerable/11-division-order.sol | precision | **no** | 0 |
| vulnerable/12-pre08-overflow.sol | arithmetic | yes | 0 |
| vulnerable/x-Claim_SigReplay.sol | signatures | yes | 0 |
| vulnerable/x-Kill_Unprotected.sol | access_control | yes | 0 |
| vulnerable/x-Lending_SpotOracle.sol | oracle | yes | SAFE-0040 high; SAFE-0084 high |
| vulnerable/x-Lottery_WeakRandom.sol | bad_randomness | yes | 0 |
| vulnerable/x-Payout_UncheckedCall.sol | unchecked_low_level_calls | yes | SAFE-0249 high |
| vulnerable/x-Proxy_Delegatecall.sol | delegatecall | yes | SAFE-0029 critical; SAFE-0033 critical; SAFE-0062 high |
| vulnerable/x-Token_OpenMint.sol | access_control | yes | 0 |
| vulnerable/x-Vault_Reentrancy.sol | reentrancy | yes | SAFE-0249 high |
| vulnerable/x-Wallet_TxOrigin.sol | access_control | yes | SAFE-0029 critical |
| vulnerable/y-Admin_Unprotected.sol | access_control | yes | 0 |
| vulnerable/y-Auction_PushRefund.sol | denial_of_service | **no** | SAFE-0001 critical |
| vulnerable/y-Bonus_CrossFunction.sol | reentrancy | **no** | 0 |
| vulnerable/y-Bounty_OrderDependence.sol | front_running | **no** | SAFE-0049 high; SAFE-0067 high; SAFE-0249 high |
| vulnerable/y-Registry_GasLoop.sol | denial_of_service | **no** | 0 |
| vulnerable/y-Riddle_Preimage.sol | front_running | **no** | 0 |
| clean/20-clean-erc20.sol | none | – | SAFE-0107 high |
| clean/21-clean-ownable.sol | none | – | SAFE-0067 high |
| clean/22-clean-vault.sol | none | – | SAFE-0018 high; SAFE-0027 high; SAFE-0052 high; SAFE-0107 high; SAFE-0208 high; SAFE-0220 high; SAFE-0249 high |
| clean/x-Claim_SigReplay.sol | none | – | SAFE-0047 high |
| clean/x-Counter_Unchecked.sol | none | – | 0 |
| clean/x-Payout_UncheckedCall.sol | none | – | SAFE-0068 high; SAFE-0249 high |
| clean/x-Token_OpenMint.sol | none | – | 0 |
| clean/x-Vault_Reentrancy.sol | none | – | SAFE-0220 high; SAFE-0249 high |
| clean/x-Wallet_TxOrigin.sol | none | – | 0 |
| clean/y-Admin_Unprotected.sol | none | – | SAFE-0067 high |
| clean/y-Auction_PushRefund.sol | none | – | SAFE-0249 high |
| clean/y-Bonus_CrossFunction.sol | none | – | 0 |
| clean/y-Bounty_OrderDependence.sol | none | – | SAFE-0049 high; SAFE-0067 high; SAFE-0249 high |
| clean/y-Registry_GasLoop.sol | none | – | 0 |
| clean/y-Riddle_Preimage.sol | none | – | 0 |

## SmartBugs curated (labelled)

Caught at medium or above: **121 of 140** (86%).

| Class | Labelled | Caught |
| --- | --- | --- |
| access_control | 18 | 12 (67%) |
| arithmetic | 15 | 14 (93%) |
| bad_randomness | 8 | 8 (100%) |
| denial_of_service | 6 | 2 (33%) |
| front_running | 4 | 1 (25%) |
| reentrancy | 31 | 29 (94%) |
| short_addresses | 1 | 0 (0%) |
| time_manipulation | 5 | 5 (100%) |
| unchecked_low_level_calls | 52 | 50 (96%) |

## Audited code (every high/critical counted as a likely false alarm)

| Corpus | Files | Files with a critical | Files with high+ | Criticals | Highs |
| --- | --- | --- | --- | --- | --- |
| openzeppelin | 109 | 19 (17%) | 40 (37%) | 42 | 64 |
| safe | 27 | 26 (96%) | 26 (96%) | 36 | 23 |
| uniswap-v3-core | 20 | 17 (85%) | 17 (85%) | 23 | 8 |
| uniswap-v2-core | 6 | 4 (67%) | 5 (83%) | 7 | 5 |
| solmate | 22 | 2 (9%) | 6 (27%) | 4 | 9 |

All audited: 68 of 184 files carry a critical (37%).

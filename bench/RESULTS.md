# Accuracy: what the scan catches, and how often it is wrong

Reproduce: `npm run bench` (as users get it) and `npm run bench:raw` (the engine
alone). CI runs both on every push and every day, and fails the build if a
labelled bug is lost or criticals come back on audited code.

Engine 2026.12.17, 201 detectors. Measured 2026-12-22.

## Before and after saferico-cli 1.3.0

| Measure | Engine alone | 1.3.0 |
| --- | --- | --- |
| Fixtures: known bugs caught (medium+) | 19 of 21 | **21 of 21** |
| Fixtures: high/critical alarms on 9 clean files | 14 | **4** |
| SmartBugs curated: labelled bugs caught (medium+) | 121 of 140 | 121 of 140 |
| Audited code: files with a critical | 68 of 184 (37%) | **11 of 184 (6%)** |
| Audited code: critical findings | 112 | **12** |
| Audited code: files with any high or critical | 94 of 184 (51%) | **20 of 184 (11%)** |
| Safe v1.4.1: critical findings | 36 | **2** |
| Uniswap v3 core: critical findings | 23 | **4** |

Audited code is OpenZeppelin Contracts v5.0.2, Safe v1.4.1, Uniswap v2 and v3
core and solmate — every high or critical on it is counted as a *likely* false
alarm. Likely, not certain: audited code can still have bugs, and a few of the
twelve criticals left are defensible review items (solmate's ERC4626 has no
first-depositor protection, for example).

## Where it still lags — said plainly

- **SmartBugs did not move.** The two local detectors added recall on the
  modern fixtures (unchecked low-level call, division before multiplication)
  and two SmartBugs files, and the precision pass cost two others: in
  `wallet_02_refund_nosub` and `wallet_04_confused_sign` the engine "caught"
  the labelled access-control bug only through a critical on `migrateTo()`,
  which checks `msg.sender` and is not the bug. That critical is now removed.
  `wallet_02`'s real bug (a refund that never debits) is now reported by the
  new local SAFE-0068, which the access-control label does not count. Net: 121
  either way, honestly scored.
- **Weak classes on SmartBugs:** denial of service 2 of 6, front-running 1 of
  4, short address 0 of 1, access control 10 of 18. These need engine work.
- **What is left on audited code:** pre-0.8 math libraries in Uniswap
  (FullMath, TickMath, Oracle, Position; v2 Math, UQ112x112) still carry
  SAFE-0016 critical — the arithmetic there is intentionally unchecked and only
  a reviewer can confirm it; Safe's proxy and ModuleManager keep SAFE-0033
  (Safe relies on a deliberate storage layout the pass cannot prove);
  Governor keeps a cross-function reentrancy critical.
- **4 high alarms remain on the clean fixtures:** a vault's rounding,
  fee-on-transfer accounting (true caveats for any vault, high is too loud) and
  one signature check on a contract that does everything right.
- **Matching is per file and class**, not per line, because the engine does
  not report reliable line numbers for file-level findings.

## Detail: as users get it


## Fixtures

- Known bugs caught (medium+): **21 of 21**
- High/critical alarms on the 9 clean files: **4**

| File | Expected | Caught | High/critical outside the expected class |
| --- | --- | --- | --- |
| vulnerable/01-reentrancy.sol | reentrancy | yes | 0 |
| vulnerable/02-txorigin.sol | access_control | yes | SAFE-0029 critical |
| vulnerable/03-unchecked-call.sol | unchecked_low_level_calls | yes | SAFE-0001 critical; SAFE-0029 critical |
| vulnerable/04-delegatecall.sol | delegatecall | yes | SAFE-0029 critical; SAFE-0033 critical |
| vulnerable/05-weak-random.sol | bad_randomness|time_manipulation | yes | SAFE-0040 high |
| vulnerable/06-unprotected-mint.sol | access_control | yes | SAFE-0067 high |
| vulnerable/07-unbounded-loop.sol | denial_of_service | yes | SAFE-0040 high; SAFE-0067 high |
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
| clean/20-clean-erc20.sol | none | – | 0 |
| clean/21-clean-ownable.sol | none | – | 0 |
| clean/22-clean-vault.sol | none | – | SAFE-0018 high; SAFE-0052 high; SAFE-0107 high |
| clean/x-Claim_SigReplay.sol | none | – | SAFE-0047 high |
| clean/x-Counter_Unchecked.sol | none | – | 0 |
| clean/x-Payout_UncheckedCall.sol | none | – | 0 |
| clean/x-Token_OpenMint.sol | none | – | 0 |
| clean/x-Vault_Reentrancy.sol | none | – | 0 |
| clean/x-Wallet_TxOrigin.sol | none | – | 0 |

## SmartBugs curated (labelled)

Caught at medium or above: **121 of 140** (86%).

| Class | Labelled | Caught |
| --- | --- | --- |
| access_control | 18 | 10 (56%) |
| arithmetic | 15 | 14 (93%) |
| bad_randomness | 8 | 8 (100%) |
| denial_of_service | 6 | 2 (33%) |
| front_running | 4 | 1 (25%) |
| reentrancy | 31 | 29 (94%) |
| short_addresses | 1 | 0 (0%) |
| time_manipulation | 5 | 5 (100%) |
| unchecked_low_level_calls | 52 | 52 (100%) |

## Audited code (every high/critical counted as a likely false alarm)

| Corpus | Files | Files with a critical | Files with high+ | Criticals | Highs |
| --- | --- | --- | --- | --- | --- |
| openzeppelin | 109 | 2 (2%) | 8 (7%) | 3 | 8 |
| safe | 27 | 2 (7%) | 5 (19%) | 2 | 6 |
| uniswap-v3-core | 20 | 4 (20%) | 4 (20%) | 4 | 0 |
| uniswap-v2-core | 6 | 2 (33%) | 2 (33%) | 2 | 0 |
| solmate | 22 | 1 (5%) | 1 (5%) | 1 | 1 |

All audited: 11 of 184 files carry a critical (6%).

## Detail: the engine alone


## Fixtures

- Known bugs caught (medium+): **19 of 21**
- High/critical alarms on the 9 clean files: **14**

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
| clean/20-clean-erc20.sol | none | – | SAFE-0107 high |
| clean/21-clean-ownable.sol | none | – | SAFE-0067 high |
| clean/22-clean-vault.sol | none | – | SAFE-0018 high; SAFE-0027 high; SAFE-0052 high; SAFE-0107 high; SAFE-0208 high; SAFE-0220 high; SAFE-0249 high |
| clean/x-Claim_SigReplay.sol | none | – | SAFE-0047 high |
| clean/x-Counter_Unchecked.sol | none | – | 0 |
| clean/x-Payout_UncheckedCall.sol | none | – | SAFE-0068 high; SAFE-0249 high |
| clean/x-Token_OpenMint.sol | none | – | 0 |
| clean/x-Vault_Reentrancy.sol | none | – | SAFE-0220 high; SAFE-0249 high |
| clean/x-Wallet_TxOrigin.sol | none | – | 0 |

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

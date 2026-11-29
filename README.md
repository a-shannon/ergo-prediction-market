# Ergo Prediction Market — Tokenized Pari-Mutuel & Blind Commit-Reveal Betting (Sigma v6)

[![CI](https://github.com/a-shannon/ergo-prediction-market/actions/workflows/ci.yml/badge.svg)](https://github.com/a-shannon/ergo-prediction-market/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**Live Interactive Lab:** [https://a-shannon.github.io/ergo-prediction-market/](https://a-shannon.github.io/ergo-prediction-market/)

Two zero-admin, eUTXO-native prediction-market architectures on **Ergo Sigma v6 (`treeVersion = 3`)**:
1. **`BinaryPredictionMarket` (`1,540 B` ErgoTree · `1,741 B` worst-case `ErgoBox`)** — Tokenized YES/NO pari-mutuel vault backed 1:1 by ERG deposits, resolving permissionlessly with **0 signatures** via an authenticated `CONTEXT.dataInputs(0)` oracle box (`oracleNftId` + `closeHeight <= R5 <= HEIGHT`), guaranteeing overflow-free `BigInt` proportional payouts, strict share/state bounds, application-level rent freshness, and automatic full refund on `INVALID` (`outcome == 3`) or zero-winner outcomes.
2. **`SealedParimutuelBet` (`1,677 B` ErgoTree · `1,848 B` worst-case `ErgoBox`)** — Anti-herding blind betting pool backed by a single **`AvlTree (0x07, key=32B, val=9B)`** state machine (`0x00 SEALED -> 0x01/0x02 REVEALED -> REMOVED on claim`) with full-`AvlTree` equality (digest + flags + key/value lengths) and exact singleton token isolation. Bettors hide their YES/NO choice during the commit window so whales cannot copy smart money; anyone refusing to reveal before `revealEndHeight` automatically **forfeits their stake straight into the winning pot**!

Both reference contracts are verified on **`sigma-state 6.0.3`** (`5/5` tests passing, `0 ERROR` on `ErgoTreeAstAnalyzer`, and support `sbt "run node-parity <url>"` against an Ergo v6 node).

---

## Measured Benchmarks (`sigma-state 6.0.3`)

| Contract | Action | ErgoTree / Worst `ErgoBox` | Measured Execution Cost (1M Block Limit) |
| :--- | :--- | :---: | :--- |
| **`BinaryPredictionMarket`** | Buy YES / NO Shares | **1,540 B / 1,741 B** | **337** (`0.03%`) |
| **`BinaryPredictionMarket`** | 0-Sig Oracle Resolution (`dataInputs(0)`) | **1,540 B / 1,741 B** | **377** (`0.04%`, `0 B` proof) |
| **`BinaryPredictionMarket`** | Exact 2.5× Winner Claim (or Invalid Refund) | **1,540 B / 1,741 B** | **388** (`0.04%`, `0 B` proof) |
| **`SealedParimutuelBet`** | Blind Commit (`AvlTree 0x07` Insert) | **1,677 B / 1,848 B** | **386** (`0.04%`) |
| **`SealedParimutuelBet`** | Honest Reveal (`Lookup` + `Update`) | **1,677 B / 1,848 B** | **493** (`0.05%`) |
| **`SealedParimutuelBet`** | 4.0× Winner + Unrevealed-Whale Forfeit Claim | **1,677 B / 1,848 B** | **568** (`0.06%`) |

### `SealedParimutuelBet` Full-Tree `AvlTree` Scaling (`1`, `100`, `1,000` Entries)

| Tree Cardinality | Commit (`pf / ext / cost`) | Reveal (`pf / ext / cost`) | Claim (`pf / ext / cost`) |
| :---: | :---: | :---: | :---: |
| **1** | `75 B` / `124 B` / **386** | `220 B` / `310 B` / **490** | `229 B` / `319 B` / **563** |
| **100** | `314 B` / `364 B` / **399** | `696 B` / `788 B` / **527** | `705 B` / `797 B` / **597** |
| **1,000** | `383 B` / `433 B` / **405** | `766 B` / `858 B` / **539** | `809 B` / `901 B` / **609** |

---

## Adversarial Test Coverage (`sbt test`)

- **BinaryPredictionMarket:** YES/NO share issuance, spoofed oracle NFT rejection, stale oracle height (`R5 < closeHeight`) rejection, 0-sig oracle resolution, exact 2.5× proportional winner payout, **1-nanoERG over-drain rejection**, losing-share claim rejection, and `INVALID (3)` 1:1 full refund.
- **SealedParimutuelBet:** Blind commits hiding YES/NO from whales, honest reveal state transition (`0x00 -> 0x01`), unrevealed whale free-option claim rejection, 4.0× winner payout absorbing forfeited whale stake, and post-removal double-claim rejection.

---

## Quick Start

```bash
sbt "test" "run demo"
sbt "run node-parity http://127.0.0.1:9052"
```

See [DESIGN.md](DESIGN.md) for the exact solvency math and `AvlTree 0x07` commit-reveal state machine.

---

## Scope & Disclaimer

Open-source MIT reference implementation, executable `sigma-state 6.0.3` test suite, and educational simulator — not externally audited or deployed with live mainnet funds.

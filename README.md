# Ergo Prediction Market — Tokenized Pari-Mutuel & Blind Commit-Reveal Betting (Sigma v6)

[![CI](https://github.com/a-shannon/ergo-prediction-market/actions/workflows/ci.yml/badge.svg)](https://github.com/a-shannon/ergo-prediction-market/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**Live Interactive Lab:** [https://a-shannon.github.io/ergo-prediction-market/](https://a-shannon.github.io/ergo-prediction-market/)

Two zero-admin, eUTXO-native prediction-market architectures on **Ergo Sigma v6 (`treeVersion = 3`)**:
1. **`BinaryPredictionMarket` (`1,198 B`)** — Tokenized YES/NO pari-mutuel vault backed 1:1 by ERG deposits, resolving permissionlessly with **0 signatures** via an authenticated `CONTEXT.dataInputs(0)` oracle box (`oracleNftId` + freshness check `R5 >= closeHeight`), guaranteeing exact `BigInt` proportional payouts and automatic full refund on `INVALID` (`outcome == 3`) or zero-winner outcomes.
2. **`SealedParimutuelBet` (`1,252 B`)** — Anti-herding blind betting pool backed by a single **`AvlTree (0x07)`** state machine (`0x00 SEALED -> 0x01/0x02 REVEALED -> REMOVED on claim`). Bettors hide their YES/NO choice during the commit window so whales cannot copy smart money; anyone refusing to reveal before `revealEndHeight` automatically **forfeits their stake straight into the winning pot**!

Both reference contracts are verified **100% byte-for-byte** against the official Ergo v6 reference node (`ergo-6.0.3.jar`).

---

## Measured Benchmarks (`sigma-state 6.0.3` / `ergo-6.0.3.jar`)

| Contract | Action | ErgoTree Size | Measured Execution Cost (1M Block Limit) |
| :--- | :--- | :---: | :--- |
| **`BinaryPredictionMarket`** | Buy YES / NO Shares | **1,198 B** | **247** (`0.02%`) |
| **`BinaryPredictionMarket`** | 0-Sig Oracle Resolution (`dataInputs(0)`) | **1,198 B** | **316** (`0.03%`, `0 B` proof) |
| **`BinaryPredictionMarket`** | Exact 2.5× Winner Claim (or Invalid Refund) | **1,198 B** | **322** (`0.03%`, `0 B` proof) |
| **`SealedParimutuelBet`** | Blind Commit (`AvlTree 0x07` Insert) | **1,252 B** | **265** (`0.03%`) |
| **`SealedParimutuelBet`** | Honest Reveal (`Lookup` + `Update`) | **1,252 B** | **356** (`0.04%`) |
| **`SealedParimutuelBet`** | 4.0× Winner + Unrevealed-Whale Forfeit Claim | **1,252 B** | **450** (`0.05%`) |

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

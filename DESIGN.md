# Architecture & Solvency Design — Ergo Prediction Market

## 1. `BinaryPredictionMarket` (`1,540 B` ErgoTree · `1,741 B` worst `ErgoBox`) — Solvency-Guaranteed Tokenized Pari-Mutuel

| Slot / Register | Contents |
| :--- | :--- |
| `tokens(0)` | `(marketNftId, 1L)` — singleton market identity |
| `tokens(1)` | `(yesTokenId, remainingYesSupply)` — pinned `>= 1L` |
| `tokens(2)` | `(noTokenId, remainingNoSupply)` — pinned `>= 1L` |
| `R4` | `Coll(closeHeight, unitErg, yesSold, noSold, outcome, carrierErg)` |

- **Exact Solvency Without Rounding Drain or Overflow:** Enforces two-sided parameter bounds (`unitErg > 0`, `carrierErg >= 1_000_000`, `outcome ∈ {0..3}`, `shares <= yesSold/noSold`), computes all buy costs and payouts in `BigInt`, authenticates `CONTEXT.dataInputs(0)` with `closeHeight <= R5 <= HEIGHT`, and checks application-level storage-rent freshness (`HEIGHT - 5 <= succ.creationInfo._1 <= HEIGHT`).
- **Zero-Winner & Invalid Edge Cases:** If `outcome == 3` (`INVALID`) OR the winning side sold `0` shares, the contract automatically switches to 1:1 `unitErg` refund mode so funds are never stranded.

---

## 2. `SealedParimutuelBet` (`1,677 B` ErgoTree · `1,848 B` worst `ErgoBox`) — Single-Tree `AvlTree (0x07)` Anti-Herding Pool

Public prediction markets suffer from copy-trading whales and last-second herding. `SealedParimutuelBet` runs a 4-phase lifecycle inside one `AvlTree (0x07: Insert + Update + Remove, key=32B, val=9B = statusByte || be64(stake))` with full-`AvlTree` equality (digest + flags + schema), exact singleton NFT vector (`SELF.tokens.size == 1`), `minBet >= 1_000_000`, and application-level storage-rent freshness:

1. **Commit (`HEIGHT < commitEnd`, `mode == 0L`):** Inserts `commitHash -> 0x00 || be64(stake)` where `commitHash = blake2b256(sideByte || salt32 || bettorPayHash)`. Neither side nor winner address is visible on-chain.
2. **Reveal (`commitEnd <= HEIGHT < revealEnd`, `mode == 1L`):** Proves `get(commitHash) == 0x00 || be64(stake)`, verifies preimage hash, updates entry to `sideByte || be64(stake)`, and increments `revYes` or `revNo`.
3. **Resolve (`HEIGHT >= revealEnd`, `mode == 2L`, 0 sigs):** Reads authenticated `CONTEXT.dataInputs(0)` oracle (`R5 >= revealEnd`). Unrevealed entries remain `0x00` and are excluded from `revYes`/`revNo`, **automatically forfeiting their ERG into `totalPool` for honest revealed winners** (defeating free-option withholding attacks!).
4. **Claim (`outcome != 0L`, `mode == 3L`, 0 sigs):** Proves `get(commitHash) == winningSide || be64(stake)`, **removes** `commitHash` from the AVL+ tree (strictly one-time claim), and pays proportional share of `totalPool` to `payHashV` with `OUTPUTS(1).R4 == SELF.id` (anti-double-satisfaction!).

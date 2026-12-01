# Private Perps circuits

Two Groth16 circuits, plus the Shield JoinSplit circuit (reused unchanged for every cash note spend).

| Circuit | Constraints (`--O2`) | Public signals | What it proves |
| :--- | :--- | :--- | :--- |
| [`perp_batch.circom`](perp_batch.circom), PerpBatch(8) | 43,656 | 57 | up to 8 opens, closes, liquidations, triggers and refunds of one market, at one price |
| [`perp_close.circom`](perp_close.circom), PerpClose(32) | 9,882 | 5 | the caller owns a position in the tree, without saying which |
| [`../shield-pool/joinsplit.circom`](../shield-pool/joinsplit.circom), JoinSplit(32) | | 8 | spends two cash notes into two outputs (open orders, withdrawals, merges) |

Both perps circuits fit the Perpetual Powers of Tau `ppot_0080_16.ptau` (2^16). The keys come from the ceremony in
[`CEREMONY.md`](CEREMONY.md).

## Leaves and hashes

```
cash note      Poseidon(npk, usdg, amount)                                   (the Shield note format)
order note     Poseidon(orderNpk, usdg, collateral)                          (JoinSplit's second output; held, never a leaf)
  orderNpk     Poseidon(ORDER_DOMAIN, market, side, size, npk, salt, limit, tp, sl)
position       Poseidon(npk, PERP_TAG, posHash)
  posHash      Poseidon(market, side, size, entry, collateral, entryFunding, salt, tp, sl)
close request  Poseidon(CLOSE_DOMAIN, posHash, npkOut, closeSalt, tp, sl)
tag            Poseidon(TAG_DOMAIN, salt, leafIndex)                         (spent once: by a close, a liquidation or a trigger)
```

`npk = Poseidon(mpk, blinding)` with the Shield keys. Domains are `keccak256("calyx-private-perps/<name>") mod p`, all
above 2^160 so they can never equal an asset id. `limit`, `tp` and `sl` are 8-decimal prices, 0 when unset.

## PerpBatch

Public signals, in order: `market, usdg, price, fundLong, fundShort, maxLeverage, openFeeBps, closeFeeBps, maintBps,
execFee, kinds, inCommit[8], outLeaf[8], tag[8], leafIndex[8]`, then 14 totals: `openLong, openShort, closeLong,
closeShort, unitsOpenLong, unitsOpenShort, unitsCloseLong, unitsCloseShort, collateralIn, feesIn, collateralOut,
payoutOut, execOut, refundOut`. The contract supplies every batch parameter from its own state.

`kinds = Σ kind_i · 8^i`:

| Kind | Consumes | Creates | Checks |
| :--- | :--- | :--- | :--- |
| 1 open | an order note | a position leaf at the batch price and funding index | open fee, leverage, limit price (a long fills at or below it, a short at or above) |
| 2 close | a close request | a cash note for the owner's chosen key | the request's take-profit / stop-loss (both unset = market close) |
| 3 liquidate | a position leaf at `leafIndex` | nothing; publishes its tag | value below maintenance |
| 4 refund | an order note | a cash note of the whole collateral | none |
| 5 trigger | a position leaf at `leafIndex` | a cash note for the position's own key | the position's own take-profit / stop-loss fires |

Value of a position at `price`:

```
pnl     = size * (price - entry) / entry          (long; reversed for a short), floored magnitude
funding = size * (index_now - index_entry) / 1e18  signed; positive means the position owes
value   = collateral + pnl - funding - closeFee
payout  = min(max(value, 0), collateral + size) - execFee
```

Division is a quotient/remainder witness with `r < den`; signed values use an offset and a sign bit; every amount and
price is range-checked to 64 bits, funding indices to 127.

## PerpClose

Public signals: `root, tag, closeCommit, market, extHash`. Proves key ownership, membership of the position leaf under
`root`, the tag from the leaf index read off the path, and that `closeCommit` commits to the same `posHash`.

## Build, keys, tests

```bash
node circuits/private-perps/build.mjs                  # compile (circom 2.2.x on the PATH)
node --test circuits/private-perps/circuits.test.mjs   # 30 tests: every slot kind and every rejection
node circuits/private-perps/fixtures.mjs               # real proofs with keys/ -> test/fixtures/private-perps.json
forge test --match-path "test/private-perps/*"         # the contract, with the real verifiers and those proofs
```

`build.mjs --dev` runs a throwaway ceremony and writes verifiers marked `DEVELOPMENT_KEY = true`; the deploy script
refuses them on chain 4663.

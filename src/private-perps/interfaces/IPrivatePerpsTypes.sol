// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

/// @notice Verifier of circuits/private-perps/perp_batch.circom, PerpBatch(8). 57 public signals.
interface IPerpBatchVerifier {
    function verify(uint256[8] calldata proof, uint256[57] calldata pubSignals) external view returns (bool);
}

/// @notice Verifier of circuits/private-perps/perp_close.circom, PerpClose(32). 5 public signals.
interface IPerpCloseVerifier {
    function verify(uint256[8] calldata proof, uint256[5] calldata pubSignals) external view returns (bool);
}

/// @notice A market's parameters. All bounded by the contract (see CalyxPrivatePerps.setMarket).
struct MarketParams {
    address feed; // Chainlink aggregator, any decimals (normalised to 8)
    uint32 maxOracleAge; // seconds a price may be old and still settle
    uint32 batchSeconds; // length of an order batch
    uint16 maxLeverage; // 1..100
    uint16 openFeeBps; // to the vault
    uint16 closeFeeBps; // to the vault
    uint16 maintBps; // maintenance margin, of size
    uint64 execFee; // USDG units per close or liquidation, to the settler
    uint128 maxOiPerSide; // USDG notional per side
    bool strictRound; // orders settle only on a price published after their batch ended
}

/// @notice A market's state.
struct MarketState {
    bool listed;
    uint128 longSize;
    uint128 shortSize;
    uint256 longUnits; // sum of size * 1e18 / entry over open longs
    uint256 shortUnits;
    int256 fundLong; // cumulative funding per unit of size, WAD; positive means longs owe
    int256 fundShort;
    uint64 lastFunding;
    uint64 markPrice; // price of the last settled batch, 8 decimals
    uint64 lastSettle;
}

/// @notice A hidden order or close request waiting for a batch.
struct Pending {
    uint8 kind; // 1 open order, 2 close request
    uint8 status; // 1 pending, 2 settled or refunded
    uint32 market;
    uint64 readyAt; // end of the batch it joined: the earliest time it may settle
}

/// @notice The public totals of one batch proof (perp_batch.circom), in pubSignals order.
struct BatchTotals {
    uint256 openLong;
    uint256 openShort;
    uint256 closeLong;
    uint256 closeShort;
    uint256 unitsOpenLong;
    uint256 unitsOpenShort;
    uint256 unitsCloseLong;
    uint256 unitsCloseShort;
    uint256 collateralIn;
    uint256 feesIn;
    uint256 collateralOut;
    uint256 payoutOut;
    uint256 execOut;
    uint256 refundOut;
}

/// @notice One batch settlement: the proof and the per-slot public values. Batch parameters come from the contract.
struct BatchProof {
    uint256[8] proof;
    uint32 market;
    /// @notice Time the market's funding is accrued to (0 = now): lets a settler prove before the block it lands in.
    ///         Within MAX_FUNDING_LAG of now and not before the market's last accrual.
    uint64 fundingTime;
    /// @notice Oracle round the batch settles at (0 = latest). A non-latest round is accepted only while its successor
    ///         is younger than ROUND_GRACE, so a settler cannot pick an old price.
    uint80 roundId;
    uint256 kinds; // sum kind_i * 8^i
    uint256[8] inCommit;
    uint256[8] outLeaf;
    uint256[8] tag;
    uint256[8] leafIndex;
    BatchTotals totals;
}

/// @notice A close request proof (perp_close.circom).
struct CloseProof {
    uint256[8] proof;
    uint256 root;
    uint256 tag;
    uint256 closeCommit;
}

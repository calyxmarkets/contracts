// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

/// @notice Shared types of Shield (docs/shield-pool, SPEC_VERSION 2.2.0). Frozen: change only with the contracts lane.

/// @notice Uniswap v4 PoolKey, field for field (Currency and IHooks are addresses; address(0) currency = native ETH).
struct V4PoolKey {
    address currency0;
    address currency1;
    uint24 fee;
    int24 tickSpacing;
    address hooks;
}

/// @notice A listed asset. `token` is the asset id (uint160) inside notes.
struct AssetConfig {
    address feed; // Chainlink AggregatorV3, asset / USD
    uint8 decimals; // token decimals, read once at listing
    bool listed;
}

/// @notice A listed pair. Direction 0 = base in (receives quote), direction 1 = quote in (receives base).
struct PairConfig {
    address base;
    address quote;
    V4PoolKey key; // the v4 pool used for the netted remainder
    uint16 maxSlippageBps; // <= MAX_SLIPPAGE_CEILING_BPS (300)
    uint32 maxAge; // oracle staleness limit in seconds, <= MAX_ORACLE_AGE (2 days)
    bool listed;
}

enum BatchStatus {
    Open, // collecting, or ended and not settled yet
    Settled,
    Failed // every order claims a refund of amountIn in its own asset
}

/// @notice One batch of one pair. Index [dir]: [0] base-in side, [1] quote-in side.
struct Batch {
    BatchStatus status;
    uint32[2] orderCount;
    uint128[2] totalIn; // [0] base in, [1] quote in
    uint128[2] totalOut; // after fee: [0] quote owed to direction-0 orders, [1] base owed to direction-1 orders
    uint128[2] refundIn; // SPEC 2.2.0: unfilled remainder returned pro rata to that side, in its own asset
}

struct Order {
    uint32 pairId;
    uint64 batchId;
    uint8 dir;
    bool claimed;
    uint96 amountIn;
    uint256 npkOut; // note public key of the claim note, fixed at order time
}

/// @notice The public part of a JoinSplit proof. pubSignals = [root, nullifiers[0], nullifiers[1], commitments[0],
///         commitments[1], publicAsset, publicAmount, extHash]; extHash is computed by the pool, never passed in.
struct SpendProof {
    uint256[24] proof;
    uint256 root;
    uint256[2] nullifiers;
    uint256[2] commitments;
    uint256 publicAsset;
    uint256 publicAmount;
}

struct WithdrawArgs {
    address recipient;
    bool unwrap; // WETH only: pay native ETH
    uint256 amount; // to recipient; publicAmount == amount + fee
    address relayer;
    uint256 fee;
}

struct OrderArgs {
    uint256 pairId;
    uint256 npkOut;
    address relayer;
    uint256 fee; // publicAmount == amountIn + fee, so amountIn = publicAmount - fee
}

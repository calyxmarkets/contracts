// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {
    AssetConfig,
    PairConfig,
    V4PoolKey,
    Batch,
    BatchStatus,
    Order,
    SpendProof,
    WithdrawArgs,
    OrderArgs
} from "./IShieldPoolTypes.sol";

/// @title ICalyxShieldPool
/// @notice Shielded balances in any amount, private transfers, batched and netted private orders, withdrawals.
///         Frozen interface of SPEC_VERSION 2.2.0 (docs/shield-pool). Lanes build against this file; a change needs the
///         contracts lane (lead) and a version bump.
interface ICalyxShieldPool {
    // ------------------------------------------------------------------ errors

    error BadParams();
    error NotListed(address token);
    error PairNotListed(uint256 pairId);
    error AlreadyListed();
    error AmountZero();
    error AmountTooLarge(); // >= 2^96
    error WrongAmount(); // msg.value or balance delta does not match
    error BadField(); // a value >= FIELD
    error BadCiphertext(); // length != CIPHERTEXT_BYTES
    error TreeFull();
    error UnknownRoot();
    error NullifierAlreadySpent(uint256 nullifier);
    error DuplicateNullifier();
    error InvalidProof();
    error BadPublicAmount();
    error BadPublicAsset();
    error FeeWithoutRelayer();
    error UnwrapNotWeth();
    error Paused();
    error BatchNotEnded(uint256 pairId, uint64 batchId);
    error BatchNotOpen(uint256 pairId, uint64 batchId);
    error BatchNotFinal(uint256 pairId, uint64 batchId);
    error AlreadyClaimed(uint256 orderId);
    error UnknownOrder(uint256 orderId);
    error SettleGasTooLow();
    error OnlySelf();
    error SlippageTooLow(uint256 got, uint256 minOut); // inside executeRemainder only; caught by settle
    error PayoutFailed();

    // ------------------------------------------------------------------ events

    /// @notice Every new leaf, in leaf order. ciphertext is 114 bytes, or empty for a claim leaf (see OrderClaimed).
    event NoteCommitted(uint256 indexed leafIndex, uint256 commitment, bytes ciphertext);
    event NullifierSpent(uint256 indexed nullifier);

    event Deposited(address indexed from, address indexed token, uint256 amount, uint256 leafIndex);
    /// @notice A transfer; publicAsset is 0 when fee is 0 (asset hidden).
    event Transferred(address indexed relayer, uint256 fee, address publicAsset);
    event Withdrawn(address indexed recipient, address indexed token, uint256 amount, bool unwrap, address indexed relayer, uint256 fee);
    /// @notice memo: 114-byte order memo encrypted to the owner (02-formats.md s4).
    event OrderPlaced(
        uint256 indexed orderId,
        uint256 indexed pairId,
        uint64 indexed batchId,
        uint8 dir,
        uint256 amountIn,
        uint256 npkOut,
        bytes memo,
        address relayer,
        uint256 fee
    );
    /// @notice baseAnswer and quoteAnswer: the Chainlink answers of the rounds in force at the batch end (asset / USD).
    ///         remainderDir: 0 base remainder sold for quote, 1 quote remainder sold for base, 2 no remainder. dexIn: the
    ///         part of the remainder filled within the bound; dexOut: what it bought. refundIn[remainderDir] = remainder -
    ///         dexIn, returned pro rata to that side (SPEC 2.2.0).
    event BatchSettled(
        uint256 indexed pairId,
        uint64 indexed batchId,
        int256 baseAnswer,
        int256 quoteAnswer,
        uint128[2] totalIn,
        uint128[2] totalOut,
        uint128[2] refundIn,
        uint8 remainderDir,
        uint256 dexIn,
        uint256 dexOut,
        uint256[2] fee
    );
    /// @notice reason: 1 oracle invalid or stale at batch end, 3 a matched output of 2^96 or more (SPEC 2.2.0: a swap
    ///         that cannot clear the bound no longer fails the batch; reason 2 is unused).
    event BatchFailed(uint256 indexed pairId, uint64 indexed batchId, uint8 reason, uint128[2] totalIn);
    /// @notice One per inserted leaf: an order of a settled batch emits its output leaf (refunded false) and, if its side
    ///         had an unfilled remainder, a refund leaf (refunded true); an order of a failed batch emits one refund leaf.
    event OrderClaimed(uint256 indexed orderId, uint256 indexed leafIndex, address token, uint256 amount, bool refunded);

    event AssetListed(address indexed token, address feed, uint8 decimals);
    event PairListed(uint256 indexed pairId, address indexed base, address indexed quote, V4PoolKey key, uint16 maxSlippageBps, uint32 maxAge);
    event PausedSet(bool paused);

    // ------------------------------------------------------------------ constants and immutables

    function FIELD() external view returns (uint256);
    function TREE_DEPTH() external view returns (uint32); // 32
    function ROOT_HISTORY() external view returns (uint32); // 100
    function CIPHERTEXT_BYTES() external view returns (uint256); // 114
    function BATCH_SECONDS() external view returns (uint64); // 600
    function GENESIS() external view returns (uint64); // batch 0 starts here
    function FEE_BPS() external view returns (uint16); // <= 50
    function MAX_SLIPPAGE_CEILING_BPS() external view returns (uint16); // 300
    function MAX_ORACLE_AGE() external view returns (uint32); // 2 days
    function MIN_SETTLE_GAS() external view returns (uint256); // 1,500,000
    function SWAP_GAS() external view returns (uint256); // 1,200,000

    function verifier() external view returns (address);
    function hasher2() external view returns (address); // PoseidonT3
    function hasher3() external view returns (address); // PoseidonT4
    function executor() external view returns (address);
    function weth() external view returns (address);
    function treasury() external view returns (address);

    // ------------------------------------------------------------------ tree and notes

    function getLastRoot() external view returns (uint256);
    function isKnownRoot(uint256 root) external view returns (bool);
    function nextLeafIndex() external view returns (uint256);
    /// @notice Up to `count` commitments from leaf `start`, in leaf order (no log scan needed).
    function getLeaves(uint256 start, uint256 count) external view returns (uint256[] memory);
    function nullifierSpent(uint256 nullifier) external view returns (bool);

    function extHashTransfer(address relayer, uint256 fee, bytes calldata ct0, bytes calldata ct1) external view returns (uint256);
    function extHashWithdraw(WithdrawArgs calldata a, bytes calldata ct0, bytes calldata ct1) external view returns (uint256);
    function extHashOrder(OrderArgs calldata a, bytes calldata memo, bytes calldata ct0, bytes calldata ct1)
        external
        view
        returns (uint256);

    // ------------------------------------------------------------------ registry

    function asset(address token) external view returns (AssetConfig memory);
    function assetList() external view returns (address[] memory);
    function pair(uint256 pairId) external view returns (PairConfig memory);
    function pairCount() external view returns (uint256);
    function paused() external view returns (bool);

    // ------------------------------------------------------------------ batches and orders

    function currentBatchId() external view returns (uint64); // (block.timestamp - GENESIS) / BATCH_SECONDS
    function batchEnd(uint64 batchId) external view returns (uint64); // GENESIS + (batchId + 1) * BATCH_SECONDS
    function batch(uint256 pairId, uint64 batchId) external view returns (Batch memory);
    function order(uint256 orderId) external view returns (Order memory);
    function orderCount() external view returns (uint256);
    /// @notice What `claim` inserts for `orderId` (SPEC 2.2.0): the output note (outToken 0 for a failed batch) and the
    ///         refund note (refundToken 0 when none). Reverts BatchNotFinal while the batch is open.
    function claimable(uint256 orderId)
        external
        view
        returns (address outToken, uint256 outAmount, address refundToken, uint256 refundAmount);

    // ------------------------------------------------------------------ user operations

    /// @notice Shield `amount` of a listed ERC-20. The pool inserts Poseidon(npk, token, amount) itself.
    function deposit(address token, uint96 amount, uint256 npk, bytes calldata ciphertext) external returns (uint256 leafIndex);
    /// @notice Shield native ETH, held as WETH.
    function depositETH(uint256 npk, bytes calldata ciphertext) external payable returns (uint256 leafIndex);

    function transfer(SpendProof calldata p, address relayer, uint256 fee, bytes calldata ct0, bytes calldata ct1) external;
    function withdraw(SpendProof calldata p, WithdrawArgs calldata a, bytes calldata ct0, bytes calldata ct1) external;
    /// @notice Escrow amountIn = publicAmount - fee of publicAsset in the open batch of a.pairId. Not while paused.
    function placeOrder(SpendProof calldata p, OrderArgs calldata a, bytes calldata memo, bytes calldata ct0, bytes calldata ct1)
        external
        returns (uint256 orderId);

    // ------------------------------------------------------------------ settlement (permissionless)

    /// @notice Net, swap the remainder, fix the rates. Any caller, any time after batchEnd. Never reverts for a market
    ///         reason: a stale oracle or a failed bound marks the batch Failed. Reverts only for BatchNotEnded,
    ///         BatchNotOpen, PairNotListed or SettleGasTooLow.
    function settle(uint256 pairId, uint64 batchId) external returns (BatchStatus);
    /// @notice Sends the protocol fees held for `token` to the treasury. Any caller.
    function collectFees(address token) external;
    function feesOwed(address token) external view returns (uint256);
    /// @notice Insert each order's output note (or refund note). Any caller; skips nothing silently: reverts on an
    ///         unknown, open or already-claimed order.
    function claim(uint256[] calldata orderIds) external;

    // ------------------------------------------------------------------ admin (exhaustive)

    function pause() external; // guardian: stops deposit, depositETH, placeOrder only
    function unpause() external; // admin
    function listAsset(address token, address feed) external; // admin, additive
    function listPair(address base, address quote, V4PoolKey calldata key, uint16 maxSlippageBps, uint32 maxAge)
        external
        returns (uint256 pairId); // admin, additive
}

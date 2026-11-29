// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {IERC20Metadata} from "@openzeppelin/contracts/token/ERC20/extensions/IERC20Metadata.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {Math} from "@openzeppelin/contracts/utils/math/Math.sol";

import {ICalyxShieldPool} from "./interfaces/ICalyxShieldPool.sol";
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
} from "./interfaces/IShieldPoolTypes.sol";
import {IJoinSplitVerifier} from "./interfaces/IJoinSplitVerifier.sol";
import {IPoseidonT3, IPoseidonT4} from "./interfaces/IPoseidon.sol";
import {IChainlinkAggregator} from "./interfaces/IChainlinkAggregator.sol";
import {ICalyxShieldExecutor} from "./interfaces/ICalyxShieldExecutor.sol";
import {IWETH9} from "./v4/IPoolManagerMinimal.sol";
import {CalyxShieldExecutor} from "./CalyxShieldExecutor.sol";

/// @title CalyxShieldPool
/// @notice Shielded balances in any amount for listed assets, private transfers, batched private orders netted at the
///         Chainlink price with the remainder swapped once on Uniswap v4, and withdrawals. docs/shield-pool, SPEC 2.1.0.
/// @dev One Poseidon Merkle tree (depth 32) for every asset. Notes: commitment = Poseidon(npk, asset, amount); the
///      JoinSplit proof spends two and creates two. Deposits and claims build their commitment on chain, so no leaf is
///      ever inserted without either a proof or the pool computing it. Not upgradeable. Withdraw, transfer, settle and
///      claim can never be paused. Holds every unit of value; the executor only ever holds a batch remainder within one
///      call.
contract CalyxShieldPool is ICalyxShieldPool, ReentrancyGuard {
    using SafeERC20 for IERC20;

    uint256 public constant FIELD = 0x30644E72E131A029B85045B68181585D2833E84879B9709143E1F593F0000001;
    uint256 public constant ZERO_VALUE = uint256(keccak256("calyx-shield-pool")) % FIELD;
    bytes32 public constant EXT_DOMAIN = keccak256("calyx-shield-pool/ext");
    uint32 public constant TREE_DEPTH = 32;
    uint32 public constant ROOT_HISTORY = 1_000;
    uint256 public constant CIPHERTEXT_BYTES = 114;
    uint64 public constant BATCH_SECONDS = 600;
    uint16 public constant MAX_FEE_BPS = 50;
    uint16 public constant MAX_SLIPPAGE_CEILING_BPS = 300;
    uint16 public constant MIN_SLIPPAGE_BPS = 30;
    uint32 public constant MAX_ORACLE_AGE = 2 days;
    uint256 public constant MIN_SETTLE_GAS = 1_500_000;
    uint256 public constant SWAP_GAS = 1_200_000;
    /// @notice A remainder worth less than this many base units of the output asset is not swapped (it stays as surplus).
    uint256 public constant MIN_SWAP_OUT = 1_000;
    /// @notice Integer rounding allowance on the swap bound (v4 rounds exact-input output down).
    uint256 public constant ROUNDING_UNITS = 2;
    uint256 internal constant AMOUNT_LIMIT = 1 << 96;
    uint256 internal constant Q96 = 1 << 96;
    uint256 internal constant MIN_SQRT_PRICE = 4295128739;
    uint256 internal constant MAX_SQRT_PRICE = 1461446703485210103287273052203988822378723970342;
    /// @notice How many Chainlink rounds settle may step back from the latest to find the round in force at batch end.
    uint256 public constant MAX_ROUND_STEPS = 32;

    uint8 internal constant KIND_TRANSFER = 1;
    uint8 internal constant KIND_WITHDRAW = 2;
    uint8 internal constant KIND_ORDER = 3;

    IJoinSplitVerifier internal immutable _verifier;
    IPoseidonT3 internal immutable _h2;
    IPoseidonT4 internal immutable _h3;
    address public immutable executor;
    address public immutable weth;
    address public immutable treasury;
    uint16 public immutable FEE_BPS;
    uint64 public immutable GENESIS;

    /// @notice Lists assets and pairs, unpauses, names the guardian and the next admin. Cannot touch funds.
    address public admin;
    /// @notice Pauses new deposits and orders only.
    address public guardian;

    error NotAdmin();
    error NotGuardian();

    event AdminSet(address admin);
    event FeesCollected(address indexed token, uint256 amount);
    event GuardianSet(address guardian);

    modifier onlyAdmin() {
        if (msg.sender != admin) revert NotAdmin();
        _;
    }

    // ---- tree ----
    uint256[TREE_DEPTH] internal _zeros;
    uint256[TREE_DEPTH] internal _filled;
    uint256 internal _lastRoot;
    uint64 internal _rootSeqNow;
    mapping(uint256 root => uint64 seq) internal _rootSeq;
    uint256[] internal _leaves;
    mapping(uint256 => bool) public nullifierSpent;
    /// @notice Protocol fees held for the treasury, per token. Pulled by `collectFees`, so a treasury that cannot receive
    ///         a token never blocks settlement.
    mapping(address token => uint256) public feesOwed;

    // ---- registry ----
    mapping(address token => AssetConfig) internal _assets;
    address[] internal _assetList;
    PairConfig[] internal _pairs;
    bool public paused;

    // ---- batches ----
    mapping(uint256 pairId => mapping(uint64 batchId => Batch)) internal _batches;
    Order[] internal _orders;

    struct Config {
        address admin;
        address guardian;
        address verifier;
        address hasher2;
        address hasher3;
        address poolManager;
        address weth;
        address treasury;
        uint16 feeBps;
        uint64 genesis;
    }

    constructor(Config memory c) {
        if (
            c.admin == address(0) || c.verifier == address(0) || c.hasher2 == address(0) || c.hasher3 == address(0)
                || c.poolManager == address(0) || c.weth == address(0) || c.feeBps > MAX_FEE_BPS
                || (c.feeBps != 0 && c.treasury == address(0)) || c.genesis > block.timestamp
        ) revert BadParams();
        _verifier = IJoinSplitVerifier(c.verifier);
        _h2 = IPoseidonT3(c.hasher2);
        _h3 = IPoseidonT4(c.hasher3);
        weth = c.weth;
        treasury = c.treasury;
        FEE_BPS = c.feeBps;
        GENESIS = c.genesis;
        executor = address(new CalyxShieldExecutor(address(this), c.poolManager, c.weth));
        admin = c.admin;
        guardian = c.guardian == address(0) ? c.admin : c.guardian;
        emit AdminSet(admin);
        emit GuardianSet(guardian);

        uint256 z = ZERO_VALUE;
        for (uint32 i; i < TREE_DEPTH; ++i) {
            _zeros[i] = z;
            _filled[i] = z;
            z = _h2.hash2(z, z);
        }
        _setRoot(z);
    }

    /// @dev WETH.withdraw pays ETH here before an unwrapped withdrawal.
    receive() external payable {
        if (msg.sender != weth) revert WrongAmount();
    }

    // ================================================================== views

    function verifier() external view returns (address) {
        return address(_verifier);
    }

    function hasher2() external view returns (address) {
        return address(_h2);
    }

    function hasher3() external view returns (address) {
        return address(_h3);
    }

    function getLastRoot() external view returns (uint256) {
        return _lastRoot;
    }

    function isKnownRoot(uint256 root) public view returns (bool) {
        uint64 s = _rootSeq[root];
        return root != 0 && s != 0 && _rootSeqNow - s < ROOT_HISTORY;
    }

    function nextLeafIndex() external view returns (uint256) {
        return _leaves.length;
    }

    function getLeaves(uint256 start, uint256 count) external view returns (uint256[] memory out) {
        uint256 n = _leaves.length;
        if (start >= n) return new uint256[](0);
        uint256 end = count > n - start ? n : start + count;
        out = new uint256[](end - start);
        for (uint256 i = start; i < end; ++i) {
            out[i - start] = _leaves[i];
        }
    }

    function extHashTransfer(address relayer, uint256 fee, bytes calldata ct0, bytes calldata ct1) public view returns (uint256) {
        return _ext(abi.encode(EXT_DOMAIN, block.chainid, address(this), KIND_TRANSFER, relayer, fee, keccak256(ct0), keccak256(ct1)));
    }

    function extHashWithdraw(WithdrawArgs calldata a, bytes calldata ct0, bytes calldata ct1) public view returns (uint256) {
        return _ext(
            abi.encode(
                EXT_DOMAIN,
                block.chainid,
                address(this),
                KIND_WITHDRAW,
                a.recipient,
                a.unwrap,
                a.amount,
                a.relayer,
                a.fee,
                keccak256(ct0),
                keccak256(ct1)
            )
        );
    }

    function extHashOrder(OrderArgs calldata a, bytes calldata memo, bytes calldata ct0, bytes calldata ct1)
        public
        view
        returns (uint256)
    {
        return _ext(
            abi.encode(
                EXT_DOMAIN,
                block.chainid,
                address(this),
                KIND_ORDER,
                a.pairId,
                a.npkOut,
                keccak256(memo),
                a.relayer,
                a.fee,
                keccak256(ct0),
                keccak256(ct1)
            )
        );
    }

    function _ext(bytes memory enc) internal pure returns (uint256) {
        return uint256(keccak256(enc)) >> 3;
    }

    function asset(address token) external view returns (AssetConfig memory) {
        return _assets[token];
    }

    function assetList() external view returns (address[] memory) {
        return _assetList;
    }

    function pair(uint256 pairId) external view returns (PairConfig memory) {
        return _pairs[pairId];
    }

    function pairCount() external view returns (uint256) {
        return _pairs.length;
    }

    function currentBatchId() public view returns (uint64) {
        return (uint64(block.timestamp) - GENESIS) / BATCH_SECONDS;
    }

    function batchEnd(uint64 batchId) public view returns (uint64) {
        return GENESIS + (batchId + 1) * BATCH_SECONDS;
    }

    function batch(uint256 pairId, uint64 batchId) external view returns (Batch memory) {
        return _batches[pairId][batchId];
    }

    function order(uint256 orderId) external view returns (Order memory) {
        return _orders[orderId];
    }

    function orderCount() external view returns (uint256) {
        return _orders.length;
    }

    function claimable(uint256 orderId)
        public
        view
        returns (address outToken, uint256 outAmount, address refundToken, uint256 refundAmount)
    {
        if (orderId >= _orders.length) revert UnknownOrder(orderId);
        Order storage o = _orders[orderId];
        Batch storage b = _batches[o.pairId][o.batchId];
        PairConfig storage p = _pairs[o.pairId];
        address own = o.dir == 0 ? p.base : p.quote;
        if (b.status == BatchStatus.Settled) {
            outToken = o.dir == 0 ? p.quote : p.base;
            outAmount = Math.mulDiv(o.amountIn, b.totalOut[o.dir], b.totalIn[o.dir]);
            uint256 r = b.refundIn[o.dir];
            if (r != 0) {
                refundAmount = Math.mulDiv(o.amountIn, r, b.totalIn[o.dir]);
                if (refundAmount != 0) refundToken = own;
            }
        } else if (b.status == BatchStatus.Failed) {
            refundToken = own;
            refundAmount = o.amountIn;
        } else {
            revert BatchNotFinal(o.pairId, o.batchId);
        }
    }

    // ================================================================== deposit

    function deposit(address token, uint96 amount, uint256 npk, bytes calldata ciphertext)
        external
        nonReentrant
        returns (uint256 leafIndex)
    {
        if (paused) revert Paused();
        if (!_assets[token].listed) revert NotListed(token);
        if (amount == 0) revert AmountZero();
        if (npk >= FIELD) revert BadField();
        if (ciphertext.length != CIPHERTEXT_BYTES) revert BadCiphertext();
        uint256 before = IERC20(token).balanceOf(address(this));
        IERC20(token).safeTransferFrom(msg.sender, address(this), amount);
        if (IERC20(token).balanceOf(address(this)) - before != amount) revert WrongAmount();
        leafIndex = _insert(_h3.hash3(npk, uint160(token), amount), ciphertext);
        emit Deposited(msg.sender, token, amount, leafIndex);
    }

    function depositETH(uint256 npk, bytes calldata ciphertext) external payable nonReentrant returns (uint256 leafIndex) {
        if (paused) revert Paused();
        if (msg.value == 0) revert AmountZero();
        if (msg.value >= AMOUNT_LIMIT) revert AmountTooLarge();
        if (npk >= FIELD) revert BadField();
        if (ciphertext.length != CIPHERTEXT_BYTES) revert BadCiphertext();
        address w = weth;
        if (!_assets[w].listed) revert NotListed(w);
        uint256 before = IERC20(w).balanceOf(address(this));
        IWETH9(w).deposit{value: msg.value}();
        if (IERC20(w).balanceOf(address(this)) - before != msg.value) revert WrongAmount();
        leafIndex = _insert(_h3.hash3(npk, uint160(w), msg.value), ciphertext);
        emit Deposited(msg.sender, w, msg.value, leafIndex);
    }

    // ================================================================== spends

    function transfer(SpendProof calldata p, address relayer, uint256 fee, bytes calldata ct0, bytes calldata ct1)
        external
        nonReentrant
    {
        if (relayer == address(0) && fee != 0) revert FeeWithoutRelayer();
        if (p.publicAmount != fee) revert BadPublicAmount();
        address token;
        if (fee == 0) {
            if (p.publicAsset != 0) revert BadPublicAsset();
        } else {
            token = _listedAsset(p.publicAsset);
        }
        _spend(p, extHashTransfer(relayer, fee, ct0, ct1), ct0, ct1);
        if (fee != 0) IERC20(token).safeTransfer(relayer, fee);
        emit Transferred(relayer, fee, token);
    }

    function withdraw(SpendProof calldata p, WithdrawArgs calldata a, bytes calldata ct0, bytes calldata ct1)
        external
        nonReentrant
    {
        if (a.relayer == address(0) && a.fee != 0) revert FeeWithoutRelayer();
        if (a.recipient == address(0)) revert BadParams();
        if (a.amount == 0) revert AmountZero();
        if (a.amount >= AMOUNT_LIMIT || a.fee >= AMOUNT_LIMIT || p.publicAmount != a.amount + a.fee) revert BadPublicAmount();
        address token = _listedAsset(p.publicAsset);
        if (a.unwrap && token != weth) revert UnwrapNotWeth();
        _spend(p, extHashWithdraw(a, ct0, ct1), ct0, ct1);
        if (a.unwrap) {
            IWETH9(token).withdraw(a.amount);
            // The recipient is bound by the proof's extHash: it is the address the note holder chose.
            // slither-disable-next-line arbitrary-send-eth
            (bool ok,) = a.recipient.call{value: a.amount}("");
            if (!ok) revert PayoutFailed();
        } else {
            IERC20(token).safeTransfer(a.recipient, a.amount);
        }
        if (a.fee != 0) IERC20(token).safeTransfer(a.relayer, a.fee);
        emit Withdrawn(a.recipient, token, a.amount, a.unwrap, a.relayer, a.fee);
    }

    function placeOrder(SpendProof calldata p, OrderArgs calldata a, bytes calldata memo, bytes calldata ct0, bytes calldata ct1)
        external
        nonReentrant
        returns (uint256 orderId)
    {
        if (paused) revert Paused();
        if (a.pairId >= _pairs.length) revert PairNotListed(a.pairId);
        if (a.relayer == address(0) && a.fee != 0) revert FeeWithoutRelayer();
        if (a.npkOut >= FIELD) revert BadField();
        if (memo.length != CIPHERTEXT_BYTES) revert BadCiphertext();
        if (p.publicAmount >= AMOUNT_LIMIT || a.fee > p.publicAmount) revert BadPublicAmount();
        uint256 amountIn = p.publicAmount - a.fee;
        if (amountIn == 0) revert AmountZero();
        PairConfig storage pc = _pairs[a.pairId];
        uint8 dir;
        if (p.publicAsset == uint160(pc.base)) dir = 0;
        else if (p.publicAsset == uint160(pc.quote)) dir = 1;
        else revert BadPublicAsset();

        uint64 batchId = currentBatchId();
        Batch storage b = _batches[a.pairId][batchId];
        // The open batch's end is in the future, so it cannot have been settled; checked anyway.
        if (b.status != BatchStatus.Open) revert BatchNotOpen(a.pairId, batchId);
        uint256 newTotal = uint256(b.totalIn[dir]) + amountIn;
        if (newTotal >= AMOUNT_LIMIT) revert AmountTooLarge();

        _spend(p, extHashOrder(a, memo, ct0, ct1), ct0, ct1);
        b.totalIn[dir] = uint128(newTotal);
        b.orderCount[dir] += 1;
        orderId = _orders.length;
        _orders.push(
            Order({
                pairId: uint32(a.pairId),
                batchId: batchId,
                dir: dir,
                claimed: false,
                amountIn: uint96(amountIn),
                npkOut: a.npkOut
            })
        );
        if (a.fee != 0) IERC20(address(uint160(p.publicAsset))).safeTransfer(a.relayer, a.fee);
        emit OrderPlaced(orderId, a.pairId, batchId, dir, amountIn, a.npkOut, memo, a.relayer, a.fee);
    }

    function _listedAsset(uint256 publicAsset) internal view returns (address token) {
        if (publicAsset >> 160 != 0) revert BadPublicAsset();
        token = address(uint160(publicAsset));
        if (!_assets[token].listed) revert BadPublicAsset();
    }

    /// @dev Checks the proof's public part, verifies it, marks both nullifiers and inserts both outputs.
    function _spend(SpendProof calldata p, uint256 extHash, bytes calldata ct0, bytes calldata ct1) internal {
        if (ct0.length != CIPHERTEXT_BYTES || ct1.length != CIPHERTEXT_BYTES) revert BadCiphertext();
        uint256 n0 = p.nullifiers[0];
        uint256 n1 = p.nullifiers[1];
        if (
            n0 >= FIELD || n1 >= FIELD || p.commitments[0] >= FIELD || p.commitments[1] >= FIELD || p.publicAsset >= FIELD
                || p.root >= FIELD
        ) revert BadField();
        if (p.publicAmount >= AMOUNT_LIMIT) revert BadPublicAmount();
        if (n0 == n1) revert DuplicateNullifier();
        if (nullifierSpent[n0]) revert NullifierAlreadySpent(n0);
        if (nullifierSpent[n1]) revert NullifierAlreadySpent(n1);
        if (!isKnownRoot(p.root)) revert UnknownRoot();
        uint256[8] memory s =
            [p.root, n0, n1, p.commitments[0], p.commitments[1], p.publicAsset, p.publicAmount, extHash];
        if (!_verifier.verifyProof(p.proof, s)) revert InvalidProof();
        nullifierSpent[n0] = true;
        nullifierSpent[n1] = true;
        emit NullifierSpent(n0);
        emit NullifierSpent(n1);
        _insert(p.commitments[0], ct0);
        _insert(p.commitments[1], ct1);
    }

    // ================================================================== tree

    function _setRoot(uint256 root) internal {
        _lastRoot = root;
        uint64 s = ++_rootSeqNow;
        _rootSeq[root] = s;
    }

    function _insert(uint256 leaf, bytes memory ciphertext) internal returns (uint256 index) {
        index = _leaves.length;
        if (index >= uint256(1) << TREE_DEPTH) revert TreeFull();
        uint256 i = index;
        uint256 cur = leaf;
        for (uint32 level; level < TREE_DEPTH; ++level) {
            if (i & 1 == 0) {
                _filled[level] = cur;
                cur = _h2.hash2(cur, _zeros[level]);
            } else {
                cur = _h2.hash2(_filled[level], cur);
            }
            i >>= 1;
        }
        _leaves.push(leaf);
        _setRoot(cur);
        emit NoteCommitted(index, leaf, ciphertext);
    }

    // ================================================================== settlement

    struct Net {
        uint256 baseIn;
        uint256 quoteIn;
        uint256 num; // quote units per base unit = num / den
        uint256 den;
        uint256[2] out; // [0] quote to dir-0 orders, [1] base to dir-1 orders
        uint8 remainderDir; // 0 base -> quote, 1 quote -> base, 2 none
        uint256 remainder;
        uint256 dexIn; // part of the remainder the pool filled within the bound
        uint256 dexOut;
    }

    /// @notice One remainder swap, as `executeRemainder` receives it. `a / b` = units of `tokenOut` per unit of `tokenIn`
    ///         at the oracle price of the batch end.
    struct SwapReq {
        uint256 pairId;
        address tokenIn;
        address tokenOut;
        uint256 amountIn;
        uint256 a;
        uint256 b;
        uint256 maxOut;
    }

    function settle(uint256 pairId, uint64 batchId) external nonReentrant returns (BatchStatus) {
        if (pairId >= _pairs.length) revert PairNotListed(pairId);
        Batch storage b = _batches[pairId][batchId];
        if (b.status != BatchStatus.Open) revert BatchNotOpen(pairId, batchId);
        if (block.timestamp < batchEnd(batchId)) revert BatchNotEnded(pairId, batchId);
        if (gasleft() < MIN_SETTLE_GAS) revert SettleGasTooLow();
        PairConfig storage pc = _pairs[pairId];

        Net memory n;
        n.baseIn = b.totalIn[0];
        n.quoteIn = b.totalIn[1];
        int256 baseAns;
        int256 quoteAns;
        if (n.baseIn == 0 && n.quoteIn == 0) {
            b.status = BatchStatus.Settled;
            emit BatchSettled(pairId, batchId, 0, 0, b.totalIn, b.totalOut, b.refundIn, 2, 0, 0, [uint256(0), 0]);
            return BatchStatus.Settled;
        }
        bool ok;
        (ok, baseAns, quoteAns, n.num, n.den) = _price(pc, batchEnd(batchId));
        if (!ok) return _fail(pairId, batchId, b, 1);

        uint256 valueB = Math.mulDiv(n.baseIn, n.num, n.den);
        // quoteIn == 0 always takes the base-excess branch: a base side worth less than one quote unit (valueB == 0)
        // must not be handed to an empty quote side.
        if (n.quoteIn != 0 && n.quoteIn >= valueB) {
            n.remainder = n.quoteIn - valueB;
            n.out[0] = valueB;
            n.out[1] = n.baseIn;
            n.remainderDir = n.remainder == 0 ? 2 : 1;
        } else {
            uint256 matchedBase = Math.mulDiv(n.quoteIn, n.den, n.num);
            n.remainder = n.baseIn - matchedBase;
            n.out[0] = n.quoteIn;
            n.out[1] = matchedBase;
            n.remainderDir = 0;
        }
        if (n.out[0] >= AMOUNT_LIMIT || n.out[1] >= AMOUNT_LIMIT) return _fail(pairId, batchId, b, 3);

        if (n.remainderDir != 2) {
            // Selling the remainder: dir 1 sells quote for base (a/b = den/num), dir 0 sells base for quote (num/den).
            SwapReq memory q = n.remainderDir == 1
                ? SwapReq(pairId, pc.quote, pc.base, n.remainder, n.den, n.num, AMOUNT_LIMIT - 1 - n.out[1])
                : SwapReq(pairId, pc.base, pc.quote, n.remainder, n.num, n.den, AMOUNT_LIMIT - 1 - n.out[0]);
            if (Math.mulDiv(q.amountIn, q.a, q.b) >= MIN_SWAP_OUT) {
                // The swap stops at the price bound; whatever it could not fill goes back to that side pro rata. A
                // revert (pool already beyond the bound, hostile pool, executor failure) is simply a zero fill.
                try this.executeRemainder{gas: SWAP_GAS}(q) returns (uint256 used, uint256 got) {
                    n.dexIn = used;
                    n.dexOut = got;
                } catch {}
            }
            b.refundIn[n.remainderDir] = uint128(n.remainder - n.dexIn);
            if (n.remainderDir == 1) n.out[1] += n.dexOut;
            else n.out[0] += n.dexOut;
        }

        uint256[2] memory fee;
        fee[0] = n.out[0] * FEE_BPS / 10_000;
        fee[1] = n.out[1] * FEE_BPS / 10_000;
        b.totalOut[0] = uint128(n.out[0] - fee[0]);
        b.totalOut[1] = uint128(n.out[1] - fee[1]);
        b.status = BatchStatus.Settled;
        if (fee[0] != 0) feesOwed[pc.quote] += fee[0];
        if (fee[1] != 0) feesOwed[pc.base] += fee[1];
        emit BatchSettled(
            pairId, batchId, baseAns, quoteAns, b.totalIn, b.totalOut, b.refundIn, n.remainderDir, n.dexIn, n.dexOut, fee
        );
        return BatchStatus.Settled;
    }

    /// @notice Settlement's swap step. Only callable by the pool itself, inside `settle`'s try. Sends the remainder to
    ///         the executor with a price limit at the bound (the oracle price minus `maxSlippageBps`, tightened by the
    ///         pool's fee allowance so the average fill also clears it), takes back what the pool could not fill, and
    ///         reverts unless the output is at least the oracle value of the filled part minus `maxSlippageBps`. A revert
    ///         undoes the transfer, so the pool's balances stay as they were and the whole remainder is refunded.
    function executeRemainder(SwapReq calldata q) external returns (uint256 used, uint256 got) {
        if (msg.sender != address(this)) revert OnlySelf();
        PairConfig storage pc = _pairs[q.pairId];
        uint160 limit = _sqrtLimit(pc, q);
        uint256 inBefore = IERC20(q.tokenIn).balanceOf(address(this));
        uint256 outBefore = IERC20(q.tokenOut).balanceOf(address(this));
        IERC20(q.tokenIn).safeTransfer(executor, q.amountIn);
        ICalyxShieldExecutor(executor).swapExactIn(pc.key, q.tokenIn, q.tokenOut, q.amountIn, limit);
        uint256 inAfter = IERC20(q.tokenIn).balanceOf(address(this));
        if (inAfter > inBefore || inBefore - inAfter > q.amountIn) revert WrongAmount();
        used = inBefore - inAfter;
        got = IERC20(q.tokenOut).balanceOf(address(this)) - outBefore;
        if (used == 0) {
            if (got != 0) revert WrongAmount();
            return (0, 0);
        }
        uint256 value = Math.mulDiv(used, q.a, q.b);
        if (value < MIN_SWAP_OUT) revert SlippageTooLow(got, MIN_SWAP_OUT); // a dust fill is not worth its rounding
        uint256 minOut = value * (10_000 - pc.maxSlippageBps) / 10_000;
        minOut = minOut > ROUNDING_UNITS ? minOut - ROUNDING_UNITS : 0;
        if (got < minOut) revert SlippageTooLow(got, minOut);
        if (got > q.maxOut) revert AmountTooLarge(); // a claim note must stay below 2^96 to be spendable
    }

    /// @dev sqrtPriceX96 limit of the remainder swap: the marginal price may fall to the oracle price minus
    ///      (maxSlippageBps - fee allowance), where the allowance covers the pool's LP fee and the largest v4 protocol fee.
    function _sqrtLimit(PairConfig storage pc, SwapReq calldata q) internal view returns (uint160) {
        uint256 keep = 10_000 - pc.maxSlippageBps + _feeAllowanceBps(pc.key.fee);
        address c0 = pc.key.currency0;
        bool nativeKey = c0 == address(0) || pc.key.currency1 == address(0);
        bool soldIsC0 = (q.tokenIn == weth && nativeKey ? address(0) : q.tokenIn) == c0;
        // pool price = currency1 per currency0. Selling c0: limit = (a/b) * keep; selling c1: limit = (b/a) / keep.
        uint256 limitX192 = soldIsC0
            ? Math.mulDiv(Math.mulDiv(q.a, Q96, q.b), keep * Q96, 10_000)
            : Math.mulDiv(Math.mulDiv(q.b, Q96, q.a), 10_000 * Q96, keep);
        uint256 r = Math.sqrt(limitX192);
        if (r <= MIN_SQRT_PRICE) r = MIN_SQRT_PRICE + 1;
        if (r >= MAX_SQRT_PRICE) r = MAX_SQRT_PRICE - 1;
        return uint160(r);
    }

    /// @dev LP fee (pips / 100 = bps, rounded up) plus 10 bps for the largest protocol fee v4 allows.
    function _feeAllowanceBps(uint24 lpFeePips) internal pure returns (uint256) {
        return (uint256(lpFeePips) + 99) / 100 + 10;
    }

    function _fail(uint256 pairId, uint64 batchId, Batch storage b, uint8 reason) internal returns (BatchStatus) {
        b.status = BatchStatus.Failed;
        emit BatchFailed(pairId, batchId, reason, b.totalIn);
        return BatchStatus.Failed;
    }

    /// @dev quote base units per base base unit = num / den, from both Chainlink feeds; ok = false if either is unusable.
    function _price(PairConfig storage pc, uint256 end)
        internal
        view
        returns (bool ok, int256 baseAns, int256 quoteAns, uint256 num, uint256 den)
    {
        AssetConfig storage ab = _assets[pc.base];
        AssetConfig storage aq = _assets[pc.quote];
        uint8 bfd;
        uint8 qfd;
        (ok, baseAns, bfd) = _read(ab.feed, pc.maxAge, end);
        if (!ok) return (false, baseAns, 0, 0, 0);
        (ok, quoteAns, qfd) = _read(aq.feed, pc.maxAge, end);
        if (!ok) return (false, baseAns, quoteAns, 0, 0);
        num = uint256(baseAns) * 10 ** (uint256(aq.decimals) + qfd);
        den = uint256(quoteAns) * 10 ** (uint256(ab.decimals) + bfd);
    }

    /// @dev The answer of the Chainlink round in force at `end` (the newest round updated at or before it), so the time
    ///      of settlement cannot choose the price. Steps back at most MAX_ROUND_STEPS rounds from the latest; the round
    ///      must be complete and at most `maxAge` older than `end`.
    function _read(address feed, uint32 maxAge, uint256 end) internal view returns (bool, int256, uint8) {
        uint8 d;
        try IChainlinkAggregator(feed).decimals() returns (uint8 dd) {
            d = dd;
        } catch {
            return (false, 0, 0);
        }
        if (d > 18) return (false, 0, 0);
        uint80 r;
        int256 answer;
        uint256 updatedAt;
        uint80 air;
        try IChainlinkAggregator(feed).latestRoundData() returns (uint80 r_, int256 a_, uint256, uint256 u_, uint80 air_) {
            (r, answer, updatedAt, air) = (r_, a_, u_, air_);
        } catch {
            return (false, 0, 0);
        }
        for (uint256 steps; updatedAt > end; ++steps) {
            // the proxy's round id is phaseId << 64 | aggregator round; never step across a phase
            if (steps == MAX_ROUND_STEPS || uint64(r) <= 1) return (false, answer, d);
            try IChainlinkAggregator(feed).getRoundData(r - 1) returns (uint80 r_, int256 a_, uint256, uint256 u_, uint80 air_) {
                (r, answer, updatedAt, air) = (r_, a_, u_, air_);
            } catch {
                return (false, answer, d);
            }
        }
        if (answer <= 0 || answer > int256(uint256(type(uint128).max))) return (false, answer, d);
        if (updatedAt == 0 || air < r || end - updatedAt > maxAge) return (false, answer, d);
        return (true, answer, d);
    }

    // ================================================================== claims

    function claim(uint256[] calldata orderIds) external nonReentrant {
        for (uint256 k; k < orderIds.length; ++k) {
            uint256 id = orderIds[k];
            (address outToken, uint256 outAmount, address refundToken, uint256 refundAmount) = claimable(id);
            Order storage o = _orders[id];
            if (o.claimed) revert AlreadyClaimed(id);
            o.claimed = true;
            // Output leaf first (a settled order always gets one, even of amount 0), then the refund leaf if any.
            if (outToken != address(0)) {
                uint256 leaf = _insert(_h3.hash3(o.npkOut, uint160(outToken), outAmount), "");
                emit OrderClaimed(id, leaf, outToken, outAmount, false);
            }
            if (refundAmount != 0) {
                uint256 leaf = _insert(_h3.hash3(o.npkOut, uint160(refundToken), refundAmount), "");
                emit OrderClaimed(id, leaf, refundToken, refundAmount, true);
            }
        }
    }

    /// @notice Sends the protocol fees held for `token` to the immutable treasury. Anyone may call it.
    function collectFees(address token) external nonReentrant {
        uint256 amt = feesOwed[token];
        if (amt == 0) revert AmountZero();
        feesOwed[token] = 0;
        IERC20(token).safeTransfer(treasury, amt);
        emit FeesCollected(token, amt);
    }

    // ================================================================== admin

    function setAdmin(address a) external onlyAdmin {
        if (a == address(0)) revert BadParams();
        admin = a;
        emit AdminSet(a);
    }

    function setGuardian(address g) external onlyAdmin {
        if (g == address(0)) revert BadParams();
        guardian = g;
        emit GuardianSet(g);
    }

    function pause() external {
        if (msg.sender != guardian && msg.sender != admin) revert NotGuardian();
        paused = true;
        emit PausedSet(true);
    }

    function unpause() external onlyAdmin {
        paused = false;
        emit PausedSet(false);
    }

    function listAsset(address token, address feed) external onlyAdmin {
        if (token == address(0) || feed == address(0)) revert BadParams();
        if (_assets[token].listed) revert AlreadyListed();
        uint8 dec = IERC20Metadata(token).decimals();
        if (dec > 30 || IChainlinkAggregator(feed).decimals() > 18) revert BadParams();
        _assets[token] = AssetConfig({feed: feed, decimals: dec, listed: true});
        _assetList.push(token);
        emit AssetListed(token, feed, dec);
    }

    function listPair(address base, address quote, V4PoolKey calldata key, uint16 maxSlippageBps, uint32 maxAge)
        external
        onlyAdmin
        returns (uint256 pairId)
    {
        if (base == quote || !_assets[base].listed || !_assets[quote].listed) revert BadParams();
        if (maxSlippageBps < MIN_SLIPPAGE_BPS || maxSlippageBps > MAX_SLIPPAGE_CEILING_BPS) revert BadParams();
        if (maxAge < 60 || maxAge > MAX_ORACLE_AGE) revert BadParams();
        address cb = _poolCurrency(base, key);
        address cq = _poolCurrency(quote, key);
        if (!((cb == key.currency0 && cq == key.currency1) || (cb == key.currency1 && cq == key.currency0))) revert BadParams();
        if (uint160(key.currency0) >= uint160(key.currency1)) revert BadParams();
        // hookless, static-fee pools only: a hook or a dynamic fee could move every batch's swap within the bound
        if (key.hooks != address(0) || key.fee >= 1_000_000) revert BadParams();
        // the price limit must leave room for the pool's fee: maxSlippageBps at least the allowance plus 10 bps
        if (maxSlippageBps < _feeAllowanceBps(key.fee) + 10) revert BadParams();
        for (uint256 i; i < _pairs.length; ++i) {
            PairConfig storage e = _pairs[i];
            if ((e.base == base && e.quote == quote) || (e.base == quote && e.quote == base)) revert AlreadyListed();
        }
        pairId = _pairs.length;
        _pairs.push(
            PairConfig({base: base, quote: quote, key: key, maxSlippageBps: maxSlippageBps, maxAge: maxAge, listed: true})
        );
        emit PairListed(pairId, base, quote, key, maxSlippageBps, maxAge);
    }

    function _poolCurrency(address token, V4PoolKey calldata key) internal view returns (address) {
        if (token == weth && (key.currency0 == address(0) || key.currency1 == address(0))) return address(0);
        return token;
    }
}

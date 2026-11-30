// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {Math} from "@openzeppelin/contracts/utils/math/Math.sol";
import {IHasher2, IHasher3, IPrivacyBasket, ISpendVerifier, Route} from "./interfaces/IPrivacyBaskets.sol";

/// @title PrivacyVault
/// @notice The one shared vault of Privacy Baskets (docs/privacy-baskets/00-spec.md). Holds every user's USDG as
///         encrypted notes in a Merkle tree, collects fixed-lot buy and sell orders per basket into batches, settles
///         them (netting at the Chainlink price, the remainder through the basket contract), inserts the claim notes,
///         and pays withdrawals to any address.
/// @dev No proxy, no delegatecall, no setter for any money parameter. The admin can pause new deposits and orders,
///      register baskets through the factory, and name a new admin or guardian; nothing else. Withdraw, merge, settle,
///      expire, claim and pushFees can never be paused. Every leaf is either computed here (deposit, claim) or proven
///      (Spend). Payouts round down, so the vault always holds at least what it owes.
contract PrivacyVault is ReentrancyGuard {
    using SafeERC20 for IERC20;

    // ================================================================== constants

    uint256 public constant FIELD = 21888242871839275222246405745257275088548364400416034343698204186575808495617;
    uint256 public constant AMOUNT_LIMIT = 1 << 96;
    uint256 public constant TREE_DEPTH = 20;
    uint256 public constant TREE_SIZE = 1 << TREE_DEPTH;
    uint256 public constant ROOT_HISTORY = 10_000;
    uint256 public constant CIPHERTEXT_BYTES = 114;
    uint256 public constant MAX_FEE_BPS = 50;
    bytes32 public constant EXT_DOMAIN = keccak256("calyx-privacy-baskets/ext");
    uint8 public constant KIND_ORDER = 1;
    uint8 public constant KIND_WITHDRAW = 2;
    uint8 public constant KIND_MERGE = 3;
    /// @dev keccak256("calyx-privacy-baskets") % FIELD, the empty leaf.
    uint256 public immutable ZERO_VALUE;

    // ================================================================== immutables

    IERC20 public immutable usdgToken;
    ISpendVerifier public immutable verifier;
    IHasher2 public immutable hasher2;
    IHasher3 public immutable hasher3;
    address public immutable factory;
    address public immutable feeSink;
    address public immutable lifi;
    uint256 public immutable feeBps;
    uint256 public immutable buyLot;
    uint256 public immutable sellLot;
    uint256 public immutable batchWindow;
    uint256 public immutable minOrders;
    uint256 public immutable maxWait;
    uint256 public immutable swapGas;
    uint256 public immutable minSettleGas;

    // ================================================================== admin

    address public admin;
    address public guardian;
    bool public paused;

    // ================================================================== tree

    uint256[TREE_DEPTH] internal _zeros;
    uint256[TREE_DEPTH] internal _filled;
    uint256 public nextLeafIndex; // global; tree id = index >> TREE_DEPTH
    uint256 public lastRoot;
    uint256 internal _rootSeqNow;
    mapping(uint256 => uint256) internal _rootSeq;
    /// @notice Final root of every full tree: valid forever, so notes in a full tree stay spendable.
    mapping(uint256 => bool) public isFinalRoot;
    mapping(uint256 => bool) public nullifierSpent;

    // ================================================================== baskets, batches, orders

    enum Status {
        Open,
        Settled,
        Failed
    }

    struct Batch {
        uint64 openedAt; // time of the first order; 0 while empty
        uint32 nBuy;
        uint32 nSell;
        Status status;
        uint8 failReason; // 1 oracle or swap or bound, 2 expired
        uint128 unitsPerBuy;
        uint128 usdgPerSell;
        uint256 price; // USDG base units per 1e18 units at settlement
    }

    struct Order {
        uint64 basketId;
        uint64 batchId;
        bool sell;
        bool claimed;
        uint256 npkOut;
    }

    address[] internal _baskets; // id -> basket
    mapping(address => uint256) public basketIdPlusOne;
    mapping(uint256 => uint256) public currentBatch; // basketId -> open batch id
    mapping(uint256 => mapping(uint256 => Batch)) internal _batches;
    Order[] internal _orders;

    // ================================================================== accounting (public, for monitoring and invariants)

    uint256 public feesOwed; // protocol fees not yet pushed to the fee sink
    uint256 public openBuyEscrow; // gross BUY_LOT of every order in an open batch
    uint256 public owedUsdg; // USDG claims of final batches not yet claimed (seller outputs, failed-buy refunds)
    mapping(uint256 => uint256) public openSellEscrow; // basketId -> units in open batches
    mapping(uint256 => uint256) public owedUnits; // basketId -> unit claims not yet claimed

    // ================================================================== types

    struct SpendProof {
        uint256[24] proof;
        uint256 root;
        uint256[2] nullifiers;
        uint256[2] commitments;
        uint256 publicAsset;
        uint256 publicAmount;
        uint256 fee;
    }

    struct OrderArgs {
        uint256 basketId;
        uint256 npkOut;
        address relayer;
    }

    struct WithdrawArgs {
        address recipient;
        bool toEth;
        uint256 minEthOut;
        uint256 amount;
        address relayer;
    }

    struct Params {
        address usdg;
        address verifier;
        address hasher2;
        address hasher3;
        address factory;
        address feeSink;
        address lifi;
        address admin;
        address guardian;
        uint256 feeBps;
        uint256 buyLot;
        uint256 sellLot;
        uint256 batchWindow;
        uint256 minOrders;
        uint256 maxWait;
        uint256 swapGas;
    }

    // ================================================================== events and errors

    event NoteCommitted(uint256 indexed leafIndex, uint256 commitment, bytes ciphertext);
    event NullifierSpent(uint256 indexed nullifier);
    event Deposited(address indexed from, uint256 amount, uint256 leafIndex);
    event OrderPlaced(uint256 indexed orderId, uint256 indexed basketId, uint256 indexed batchId, bool sell, uint256 npkOut, bytes memo);
    event BatchSettled(
        uint256 indexed basketId, uint256 indexed batchId, uint256 nBuy, uint256 nSell, uint256 price, uint256 unitsPerBuy, uint256 usdgPerSell, uint256 fee
    );
    event BatchFailed(uint256 indexed basketId, uint256 indexed batchId, uint8 reason, bytes detail);
    event OrderClaimed(uint256 indexed orderId, uint256 leafIndex, uint256 commitment, uint256 asset, uint256 amount);
    event Withdrawn(address indexed recipient, uint256 amount, bool toEth, uint256 ethOut, address indexed relayer, uint256 fee);
    event Merged(uint256 asset, address indexed relayer, uint256 fee);
    event RelayerPaid(address indexed relayer, uint256 fee);
    event FeesPushed(uint256 amount);
    event BasketRegistered(uint256 indexed basketId, address basket);
    event Paused(address by);
    event Unpaused(address by);
    event AdminChanged(address admin);
    event GuardianChanged(address guardian);

    error BadParams();
    error NotAdmin();
    error NotGuardian();
    error NotFactory();
    error NotSelf();
    error IsPaused();
    error BadField();
    error BadCiphertext();
    error BadAmount();
    error BadAsset();
    error BadRelayer();
    error DuplicateNullifier();
    error NullifierAlreadySpent(uint256 nullifier);
    error UnknownRoot();
    error InvalidProof();
    error UnknownBasket();
    error ShortDeposit();
    error NotReady();
    error NotExpirable();
    error NotFinal(uint256 orderId);
    error AlreadyClaimed(uint256 orderId);
    error SettleGasTooLow();
    error EthRouteFailed(bytes reason);
    error EthTooLow(uint256 got, uint256 min);
    error RouteOverspent();
    error SettleFailed(bytes reason);

    // ================================================================== constructor

    constructor(Params memory p) {
        if (
            p.usdg.code.length == 0 || p.verifier.code.length == 0 || p.hasher2.code.length == 0 || p.hasher3.code.length == 0
                || p.factory == address(0) || p.feeSink == address(0) || p.lifi.code.length == 0 || p.admin == address(0)
                || p.guardian == address(0)
        ) revert BadParams();
        if (p.feeBps > MAX_FEE_BPS || p.buyLot == 0 || p.buyLot >= AMOUNT_LIMIT || p.sellLot == 0 || p.sellLot >= AMOUNT_LIMIT) {
            revert BadParams();
        }
        if (p.batchWindow < 60 || p.minOrders == 0 || p.minOrders > 1000 || p.maxWait <= p.batchWindow || p.maxWait > 7 days) {
            revert BadParams();
        }
        if (p.swapGas < 500_000 || p.swapGas > 20_000_000) revert BadParams();
        usdgToken = IERC20(p.usdg);
        verifier = ISpendVerifier(p.verifier);
        hasher2 = IHasher2(p.hasher2);
        hasher3 = IHasher3(p.hasher3);
        factory = p.factory;
        feeSink = p.feeSink;
        lifi = p.lifi;
        admin = p.admin;
        guardian = p.guardian;
        feeBps = p.feeBps;
        buyLot = p.buyLot;
        sellLot = p.sellLot;
        batchWindow = p.batchWindow;
        minOrders = p.minOrders;
        maxWait = p.maxWait;
        swapGas = p.swapGas;
        minSettleGas = p.swapGas + p.swapGas / 63 + 300_000;

        uint256 z = uint256(keccak256("calyx-privacy-baskets")) % FIELD;
        ZERO_VALUE = z;
        for (uint256 i; i < TREE_DEPTH; ++i) {
            _zeros[i] = z;
            _filled[i] = z;
            z = IHasher2(p.hasher2).hash2(z, z);
        }
        _setRoot(z);
    }

    // ================================================================== admin

    function pause() external {
        if (msg.sender != guardian && msg.sender != admin) revert NotGuardian();
        paused = true;
        emit Paused(msg.sender);
    }

    function unpause() external {
        if (msg.sender != admin) revert NotAdmin();
        paused = false;
        emit Unpaused(msg.sender);
    }

    function setAdmin(address a) external {
        if (msg.sender != admin) revert NotAdmin();
        if (a == address(0)) revert BadParams();
        admin = a;
        emit AdminChanged(a);
    }

    function setGuardian(address g) external {
        if (msg.sender != admin) revert NotAdmin();
        if (g == address(0)) revert BadParams();
        guardian = g;
        emit GuardianChanged(g);
    }

    /// @notice Called by the factory when the admin creates a basket. Additive; a basket can never be removed.
    function registerBasket(address basket) external returns (uint256 basketId) {
        if (msg.sender != factory) revert NotFactory();
        if (basket == address(0) || basketIdPlusOne[basket] != 0 || IPrivacyBasket(basket).vault() != address(this)) revert BadParams();
        basketId = _baskets.length;
        _baskets.push(basket);
        basketIdPlusOne[basket] = basketId + 1;
        emit BasketRegistered(basketId, basket);
    }

    // ================================================================== views

    function usdg() external view returns (address) {
        return address(usdgToken);
    }

    function basketCount() external view returns (uint256) {
        return _baskets.length;
    }

    function basketOf(uint256 basketId) public view returns (address) {
        if (basketId >= _baskets.length) revert UnknownBasket();
        return _baskets[basketId];
    }

    function batch(uint256 basketId, uint256 batchId) external view returns (Batch memory) {
        return _batches[basketId][batchId];
    }

    function orderCount() external view returns (uint256) {
        return _orders.length;
    }

    function order(uint256 orderId) external view returns (Order memory) {
        return _orders[orderId];
    }

    function isKnownRoot(uint256 root) public view returns (bool) {
        if (root == 0) return false;
        if (isFinalRoot[root]) return true;
        uint256 s = _rootSeq[root];
        return s != 0 && _rootSeqNow - s < ROOT_HISTORY;
    }

    /// @notice True when the basket's open batch can be settled now (00-spec section 5.1).
    function isReady(uint256 basketId) public view returns (bool) {
        Batch storage b = _batches[basketId][currentBatch[basketId]];
        return b.openedAt != 0 && block.timestamp >= uint256(b.openedAt) + batchWindow && uint256(b.nBuy) + b.nSell >= minOrders;
    }

    function isExpirable(uint256 basketId) public view returns (bool) {
        Batch storage b = _batches[basketId][currentBatch[basketId]];
        return b.openedAt != 0 && block.timestamp >= uint256(b.openedAt) + maxWait;
    }

    function buyLotFee() public view returns (uint256) {
        return (buyLot * feeBps) / 10_000;
    }

    function extHashOrder(OrderArgs calldata a, uint256 fee, bytes calldata memo, bytes calldata ct0, bytes calldata ct1)
        public
        view
        returns (uint256)
    {
        return _ext(
            abi.encode(EXT_DOMAIN, block.chainid, address(this), KIND_ORDER, a.basketId, a.npkOut, keccak256(memo), a.relayer, fee, keccak256(ct0), keccak256(ct1))
        );
    }

    /// @dev Binds keccak256(ethRoute) too (review M-1), so nobody can swap in another route; empty route when !toEth.
    function extHashWithdraw(WithdrawArgs calldata a, uint256 fee, bytes calldata ethRoute, bytes calldata ct0, bytes calldata ct1)
        public
        view
        returns (uint256)
    {
        return _ext(
            abi.encode(
                EXT_DOMAIN,
                block.chainid,
                address(this),
                KIND_WITHDRAW,
                a.recipient,
                a.toEth,
                a.minEthOut,
                a.amount,
                keccak256(ethRoute),
                a.relayer,
                fee,
                keccak256(ct0),
                keccak256(ct1)
            )
        );
    }

    function extHashMerge(address relayer, uint256 fee, bytes calldata ct0, bytes calldata ct1) public view returns (uint256) {
        return _ext(abi.encode(EXT_DOMAIN, block.chainid, address(this), KIND_MERGE, relayer, fee, keccak256(ct0), keccak256(ct1)));
    }

    function _ext(bytes memory enc) internal pure returns (uint256) {
        return uint256(keccak256(enc)) >> 3;
    }

    // ================================================================== deposit

    /// @notice Pulls `amount` USDG from the caller and inserts the note Poseidon(npk, USDG, amount), computed here.
    ///         The deposit says nothing about which basket the money is for.
    function deposit(uint256 npk, uint256 amount, bytes calldata ciphertext) external nonReentrant returns (uint256 leafIndex) {
        if (paused) revert IsPaused();
        if (amount == 0 || amount >= AMOUNT_LIMIT) revert BadAmount();
        if (npk >= FIELD) revert BadField();
        if (ciphertext.length != CIPHERTEXT_BYTES) revert BadCiphertext();
        uint256 before = usdgToken.balanceOf(address(this));
        usdgToken.safeTransferFrom(msg.sender, address(this), amount);
        if (usdgToken.balanceOf(address(this)) - before != amount) revert ShortDeposit();
        leafIndex = _insert(hasher3.hash3(npk, uint160(address(usdgToken)), amount), ciphertext);
        emit Deposited(msg.sender, amount, leafIndex);
    }

    // ================================================================== proofs

    /// @notice One fixed lot into the basket's open batch: a buy (publicAsset USDG, BUY_LOT) or a sell (publicAsset the
    ///         basket's unit id, SELL_LOT). The relayer fee leaves the USDG leg to `a.relayer`.
    function placeOrder(SpendProof calldata p, OrderArgs calldata a, bytes calldata memo, bytes calldata ct0, bytes calldata ct1)
        external
        nonReentrant
        returns (uint256 orderId)
    {
        if (paused) revert IsPaused();
        address basket = basketOf(a.basketId);
        bool sell;
        if (p.publicAsset == uint160(address(usdgToken))) {
            if (p.publicAmount != buyLot) revert BadAmount();
        } else if (p.publicAsset == uint160(basket)) {
            if (p.publicAmount != sellLot) revert BadAmount();
            sell = true;
        } else {
            revert BadAsset();
        }
        if (a.npkOut >= FIELD) revert BadField();
        if (memo.length != CIPHERTEXT_BYTES) revert BadCiphertext();
        _spend(p, extHashOrder(a, p.fee, memo, ct0, ct1), a.relayer, ct0, ct1);

        if (isExpirable(a.basketId)) {
            uint256 old = currentBatch[a.basketId];
            _fail(a.basketId, old, _batches[a.basketId][old], 2, ""); // review L-6
        }
        // A ready batch is frozen: later orders wait in the next batch, so nobody can join a batch at a price already
        // known to be stale (review M-2).
        uint256 batchId = currentBatch[a.basketId] + (isReady(a.basketId) ? 1 : 0);
        Batch storage b = _batches[a.basketId][batchId];
        if (b.openedAt == 0) b.openedAt = uint64(block.timestamp);
        if (sell) {
            b.nSell += 1;
            openSellEscrow[a.basketId] += sellLot;
        } else {
            b.nBuy += 1;
            openBuyEscrow += buyLot;
        }
        orderId = _orders.length;
        _orders.push(Order(uint64(a.basketId), uint64(batchId), sell, false, a.npkOut));
        emit OrderPlaced(orderId, a.basketId, batchId, sell, a.npkOut, memo);
        _payRelayer(a.relayer, p.fee);
    }

    /// @notice Pays `a.amount` USDG to `a.recipient`, or ETH bought with it through one LI.FI route (`ethRoute`, chosen by
    ///         the submitter; the proof binds `minEthOut`, measured at the recipient). Never paused.
    function withdraw(SpendProof calldata p, WithdrawArgs calldata a, bytes calldata ethRoute, bytes calldata ct0, bytes calldata ct1)
        external
        nonReentrant
    {
        if (p.publicAsset != uint160(address(usdgToken))) revert BadAsset();
        if (a.amount == 0 || p.publicAmount != a.amount) revert BadAmount();
        if (a.recipient == address(0)) revert BadParams();
        if (!a.toEth && ethRoute.length != 0) revert BadParams();
        _spend(p, extHashWithdraw(a, p.fee, ethRoute, ct0, ct1), a.relayer, ct0, ct1);
        uint256 ethOut;
        if (!a.toEth) {
            usdgToken.safeTransfer(a.recipient, a.amount);
        } else {
            uint256 usdgBefore = usdgToken.balanceOf(address(this));
            uint256 ethBefore = a.recipient.balance;
            usdgToken.forceApprove(lifi, a.amount);
            (bool ok, bytes memory ret) = lifi.call(ethRoute);
            if (!ok) revert EthRouteFailed(ret);
            usdgToken.forceApprove(lifi, 0);
            if (usdgBefore - usdgToken.balanceOf(address(this)) != a.amount) revert RouteOverspent(); // exact spend (review M-1)
            ethOut = a.recipient.balance - ethBefore;
            if (ethOut < a.minEthOut) revert EthTooLow(ethOut, a.minEthOut);
        }
        emit Withdrawn(a.recipient, a.amount, a.toEth, ethOut, a.relayer, p.fee);
        _payRelayer(a.relayer, p.fee);
    }

    /// @notice Joins notes (publicAmount 0). Main leg in USDG or a basket's units; the fee leaves the USDG leg.
    function merge(SpendProof calldata p, address relayer, bytes calldata ct0, bytes calldata ct1) external nonReentrant {
        if (p.publicAmount != 0) revert BadAmount();
        if (p.publicAsset != uint160(address(usdgToken)) && p.publicAsset >= (1 << 160)) revert BadAsset();
        if (p.publicAsset != uint160(address(usdgToken)) && basketIdPlusOne[address(uint160(p.publicAsset))] == 0) revert BadAsset();
        _spend(p, extHashMerge(relayer, p.fee, ct0, ct1), relayer, ct0, ct1);
        emit Merged(p.publicAsset, relayer, p.fee);
        _payRelayer(relayer, p.fee);
    }

    function _spend(SpendProof calldata p, uint256 extHash, address relayer, bytes calldata ct0, bytes calldata ct1) internal {
        if (ct0.length != CIPHERTEXT_BYTES || ct1.length != CIPHERTEXT_BYTES) revert BadCiphertext();
        if (relayer == address(0) && p.fee != 0) revert BadRelayer();
        uint256 n0 = p.nullifiers[0];
        uint256 n1 = p.nullifiers[1];
        if (
            n0 >= FIELD || n1 >= FIELD || p.commitments[0] >= FIELD || p.commitments[1] >= FIELD || p.publicAsset >= FIELD
                || p.root >= FIELD
        ) revert BadField();
        if (p.publicAmount >= AMOUNT_LIMIT || p.fee >= AMOUNT_LIMIT) revert BadAmount();
        if (n0 == n1) revert DuplicateNullifier();
        if (nullifierSpent[n0]) revert NullifierAlreadySpent(n0);
        if (nullifierSpent[n1]) revert NullifierAlreadySpent(n1);
        if (!isKnownRoot(p.root)) revert UnknownRoot();
        uint256[9] memory s = [p.root, n0, n1, p.commitments[0], p.commitments[1], p.publicAsset, p.publicAmount, p.fee, extHash];
        if (!verifier.verifyProof(p.proof, s)) revert InvalidProof();
        nullifierSpent[n0] = true;
        nullifierSpent[n1] = true;
        emit NullifierSpent(n0);
        emit NullifierSpent(n1);
        _insert(p.commitments[0], ct0);
        _insert(p.commitments[1], ct1);
    }

    function _payRelayer(address relayer, uint256 fee) internal {
        if (fee == 0) return;
        usdgToken.safeTransfer(relayer, fee);
        emit RelayerPaid(relayer, fee);
    }

    // ================================================================== settlement

    struct Outcome {
        uint256 price;
        uint256 unitsToBuyers;
        uint256 usdgToSellers; // gross, before the sellers' fee
        uint256 usdgReturned; // USDG the basket sent back unused on a buy (surplus)
    }

    /// @notice Settles the basket's open batch when it is ready. Permissionless. All or nothing: if the oracle is
    ///         unusable or the basket's swap misses its bound, the batch fails and every order claims its lot back.
    function settle(uint256 basketId, Route[] calldata routes) external nonReentrant {
        address basket = basketOf(basketId);
        if (!isReady(basketId)) revert NotReady();
        uint256 batchId = currentBatch[basketId];
        Batch storage b = _batches[basketId][batchId];
        if (gasleft() < minSettleGas) revert SettleGasTooLow();

        uint256 B = uint256(b.nBuy) * (buyLot - buyLotFee());
        uint256 S = uint256(b.nSell) * sellLot;
        // An unusable oracle is outside the settler's control: the batch fails and refunds (O-1).
        try IPrivacyBasket(basket).unitPrice() returns (uint256 p) {
            if (p == 0) {
                _fail(basketId, batchId, b, 1, "price");
                return;
            }
        } catch (bytes memory reason) {
            _fail(basketId, batchId, b, 1, reason);
            return;
        }
        // A route that misses the bound is the settler's fault: the call reverts and the batch stays open for a better
        // route, so nobody can fail batches at will (review H-1). `expire` closes it after maxWait if no route ever fits.
        try this.executeSettle{gas: swapGas}(basket, B, S, routes) returns (Outcome memory o) {
            uint256 sellerFee = (o.usdgToSellers * feeBps) / 10_000;
            uint256 buyerFee = uint256(b.nBuy) * buyLotFee();
            uint256 unitsPerBuy = b.nBuy == 0 ? 0 : o.unitsToBuyers / b.nBuy;
            uint256 usdgPerSell = b.nSell == 0 ? 0 : (o.usdgToSellers - sellerFee) / b.nSell;
            if (unitsPerBuy >= AMOUNT_LIMIT || usdgPerSell >= AMOUNT_LIMIT) {
                _fail(basketId, batchId, b, 1, "amount");
                return;
            }
            b.status = Status.Settled;
            b.price = o.price;
            b.unitsPerBuy = uint128(unitsPerBuy);
            b.usdgPerSell = uint128(usdgPerSell);
            feesOwed += buyerFee + sellerFee;
            openBuyEscrow -= uint256(b.nBuy) * buyLot;
            openSellEscrow[basketId] -= S;
            owedUsdg += usdgPerSell * b.nSell;
            owedUnits[basketId] += unitsPerBuy * b.nBuy;
            emit BatchSettled(basketId, batchId, b.nBuy, b.nSell, o.price, unitsPerBuy, usdgPerSell, buyerFee + sellerFee);
            currentBatch[basketId] = batchId + 1;
        } catch (bytes memory reason) {
            revert SettleFailed(reason);
        }
    }

    /// @notice Inner settlement, a self-call so that any revert undoes every transfer it made.
    function executeSettle(address basket, uint256 B, uint256 S, Route[] calldata routes) external returns (Outcome memory o) {
        if (msg.sender != address(this)) revert NotSelf();
        IPrivacyBasket bk = IPrivacyBasket(basket);
        o.price = bk.unitPrice(); // reverts on an unusable feed
        if (o.price == 0) revert BadAmount();
        uint256 SV = Math.mulDiv(S, o.price, 1e18); // floor: sellers get no more than their units are worth
        // With no buyer (B == 0) the sell branch runs even if the sell side rounds to zero value, so sellers' units are
        // never handed to an empty buy side.
        if (B > 0 && B >= SV) {
            uint256 R = B - SV;
            uint256 newUnits;
            if (R > 0) {
                uint256 before = usdgToken.balanceOf(address(this));
                usdgToken.safeTransfer(basket, R);
                newUnits = bk.buy(R, routes);
                o.usdgReturned = usdgToken.balanceOf(address(this)) + R - before;
            }
            o.unitsToBuyers = S + newUnits;
            o.usdgToSellers = SV;
        } else {
            uint256 matchedUnits = Math.mulDiv(B, 1e18, o.price); // floor: buyers get no more than they paid for
            uint256 E = S - matchedUnits;
            uint256 before = usdgToken.balanceOf(address(this));
            uint256 out = bk.sell(E, routes);
            uint256 got = usdgToken.balanceOf(address(this)) - before;
            if (got < out) revert BadAmount();
            o.unitsToBuyers = matchedUnits;
            o.usdgToSellers = B + out;
        }
    }

    /// @notice Closes a batch that waited `maxWait` without reaching `minOrders`: every order claims its lot back.
    function expire(uint256 basketId) external nonReentrant {
        basketOf(basketId);
        if (!isExpirable(basketId)) revert NotExpirable();
        uint256 batchId = currentBatch[basketId];
        _fail(basketId, batchId, _batches[basketId][batchId], 2, "");
    }

    function _fail(uint256 basketId, uint256 batchId, Batch storage b, uint8 reason, bytes memory detail) internal {
        b.status = Status.Failed;
        b.failReason = reason;
        uint256 buyEscrow = uint256(b.nBuy) * buyLot;
        uint256 sellEscrow = uint256(b.nSell) * sellLot;
        openBuyEscrow -= buyEscrow;
        owedUsdg += buyEscrow;
        openSellEscrow[basketId] -= sellEscrow;
        owedUnits[basketId] += sellEscrow;
        currentBatch[basketId] = batchId + 1;
        emit BatchFailed(basketId, batchId, reason, detail);
    }

    // ================================================================== claim

    /// @notice Inserts the output (or refund) note of each order of a final batch. Permissionless; the note can only be
    ///         spent by the holder of the order's npkOut keys.
    function claim(uint256[] calldata orderIds) external nonReentrant {
        for (uint256 k; k < orderIds.length; ++k) {
            uint256 id = orderIds[k];
            Order storage o = _orders[id];
            if (o.claimed) revert AlreadyClaimed(id);
            Batch storage b = _batches[o.basketId][o.batchId];
            if (b.status == Status.Open) revert NotFinal(id);
            o.claimed = true;
            address basket = _baskets[o.basketId];
            uint256 asset;
            uint256 amount;
            if (b.status == Status.Settled) {
                if (o.sell) {
                    (asset, amount) = (uint160(address(usdgToken)), b.usdgPerSell);
                    owedUsdg -= amount;
                } else {
                    (asset, amount) = (uint160(basket), b.unitsPerBuy);
                    owedUnits[o.basketId] -= amount;
                }
            } else if (o.sell) {
                (asset, amount) = (uint160(basket), sellLot);
                owedUnits[o.basketId] -= amount;
            } else {
                (asset, amount) = (uint160(address(usdgToken)), buyLot);
                owedUsdg -= amount;
            }
            uint256 c = hasher3.hash3(o.npkOut, asset, amount);
            uint256 leaf = _insert(c, "");
            emit OrderClaimed(id, leaf, c, asset, amount);
        }
    }

    // ================================================================== fees

    /// @notice Sends accrued protocol fees to the immutable fee sink. Permissionless, never paused.
    function pushFees() external nonReentrant {
        uint256 f = feesOwed;
        feesOwed = 0;
        if (f > 0) usdgToken.safeTransfer(feeSink, f);
        emit FeesPushed(f);
    }

    // ================================================================== tree

    function _setRoot(uint256 root) internal {
        lastRoot = root;
        uint256 s = ++_rootSeqNow;
        _rootSeq[root] = s;
    }

    function _insert(uint256 leaf, bytes memory ciphertext) internal returns (uint256 index) {
        index = nextLeafIndex;
        uint256 i = index & (TREE_SIZE - 1);
        if (i == 0 && index != 0) {
            // The previous tree is full: its last root stays valid forever, and a fresh tree starts.
            isFinalRoot[lastRoot] = true;
            for (uint256 l; l < TREE_DEPTH; ++l) _filled[l] = _zeros[l];
        }
        uint256 cur = leaf;
        for (uint256 level; level < TREE_DEPTH; ++level) {
            if (i & 1 == 0) {
                _filled[level] = cur;
                cur = hasher2.hash2(cur, _zeros[level]);
            } else {
                cur = hasher2.hash2(_filled[level], cur);
            }
            i >>= 1;
        }
        nextLeafIndex = index + 1;
        _setRoot(cur);
        emit NoteCommitted(index, leaf, ciphertext);
    }
}

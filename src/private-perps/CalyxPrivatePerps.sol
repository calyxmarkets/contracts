// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {Math} from "@openzeppelin/contracts/utils/math/Math.sol";

import {IJoinSplitVerifier} from "../shield-pool/interfaces/IJoinSplitVerifier.sol";
import {IPoseidonT3, IPoseidonT4} from "../shield-pool/interfaces/IPoseidon.sol";
import {IChainlinkAggregator} from "../shield-pool/interfaces/IChainlinkAggregator.sol";
import {SpendProof} from "../shield-pool/interfaces/IShieldPoolTypes.sol";
import {
    IPerpBatchVerifier,
    IPerpCloseVerifier,
    MarketParams,
    MarketState,
    Pending,
    BatchTotals,
    BatchProof,
    CloseProof
} from "./interfaces/IPrivatePerpsTypes.sol";

/// @title CalyxPrivatePerps
/// @notice Perpetual futures on tokenized stocks and crypto, settled in USDG, with hidden positions.
///         README.md (Private Perps) and circuits/private-perps/README.md, SPEC 1.0.0.
/// @dev How it works:
///      - Cash: USDG deposited here becomes notes in one Poseidon tree (depth 32), the Shield note format
///        commitment = Poseidon(npk, usdg, amount). Notes are spent with the Shield JoinSplit circuit and its verifier.
///      - Open: a JoinSplit spends cash notes into a change note and an order note whose key commits to the market,
///        side, size, position key and salt. The order joins the market's current batch. Nothing about its size or
///        side is public; its payload is encrypted to the operator.
///      - Close: the owner proves (perp_close) that it owns a position leaf, spends the position's tag and posts a close
///        request (market close, or take-profit / stop-loss).
///      - Settle: after a batch ends, one PerpBatch proof settles up to 8 orders, closes, liquidations and refunds of one
///        market at the oracle price and the market's funding index. Positions and payouts become new leaves; only the
///        batch totals are public, and the books move by the totals.
///      - Vault: liquidity providers deposit USDG into one vault that takes the other side of every trade. Profit is
///        capped at the position size and the vault must hold the full size of every open position (`reserved`), so
///        every winning position can always be paid.
///      Liveness: the operator settles. If it stops, anyone may settle an order `escapeDelay` after its batch ended, and
///      liquidations are open to anyone at any time; every slot is proven, so a settler cannot change a result.
///      Trust: the operator reads order payloads (privacy, not funds); it cannot move funds or settle a wrong result.
///      Not upgradeable. Withdrawals, closes, settlement and liquidations can never be paused. Not audited.
contract CalyxPrivatePerps is ReentrancyGuard {
    using SafeERC20 for IERC20;

    // ------------------------------------------------------------------ constants

    uint256 public constant FIELD = 0x30644E72E131A029B85045B68181585D2833E84879B9709143E1F593F0000001;
    /// @notice Empty-leaf value: the same as the Shield pool's, so the Shield tree code serves both trees.
    uint256 public constant ZERO_VALUE = uint256(keccak256("calyx-shield-pool")) % FIELD;
    bytes32 public constant EXT_DOMAIN = keccak256("calyx-private-perps/ext");
    uint32 public constant TREE_DEPTH = 32;
    uint32 public constant ROOT_HISTORY = 1_000;
    uint256 public constant SLOTS = 8;
    uint256 public constant NOTE_CIPHERTEXT_BYTES = 114;
    /// @notice Order payload: 159 bytes for the operator, then a 159-byte memo encrypted to the owner (recovery).
    uint256 public constant OPEN_PAYLOAD_BYTES = 318;
    /// @notice Close payload: 223 bytes for the operator, then a 159-byte memo encrypted to the owner (recovery).
    uint256 public constant CLOSE_PAYLOAD_BYTES = 382;
    /// @notice Notes, collateral and sizes stay below 2^64 USDG units, the batch circuit's range.
    uint256 public constant AMOUNT_LIMIT = 1 << 64;
    uint256 public constant FUND_OFFSET = 1 << 126;
    int256 public constant MAX_FUND_ABS = int256(1 << 100);
    uint256 public constant WAD = 1e18;
    uint256 public constant BPS = 10_000;
    uint16 public constant MAX_LEVERAGE = 100;
    uint16 public constant MAX_FEE_BPS = 50;
    uint16 public constant MIN_MAINT_BPS = 10;
    uint16 public constant MAX_MAINT_BPS = 1_000;
    uint64 public constant MAX_EXEC_FEE = 5e6; // 5 USDG
    uint32 public constant MIN_BATCH_SECONDS = 5;
    uint32 public constant MAX_BATCH_SECONDS = 1 hours;
    uint32 public constant MAX_ORACLE_AGE = 3 days;
    uint32 public constant MAX_FUNDING_LAG = 10 minutes;
    uint32 public constant ROUND_GRACE = 2 minutes;
    /// @notice Funding per second at full skew (one side's open interest equal to the vault), WAD. About 0.01% an hour.
    uint256 public constant FUNDING_K = 27_777_777_777;
    uint256 private constant VIRTUAL_SHARES = 1e6;

    uint8 internal constant KIND_TRANSFER = 1;
    uint8 internal constant KIND_WITHDRAW = 2;
    uint8 internal constant KIND_OPEN = 3;
    uint8 internal constant KIND_CLOSE = 4;

    uint8 internal constant SLOT_NONE = 0;
    uint8 internal constant SLOT_OPEN = 1;
    uint8 internal constant SLOT_CLOSE = 2;
    uint8 internal constant SLOT_LIQUIDATE = 3;
    uint8 internal constant SLOT_REFUND = 4;
    uint8 internal constant SLOT_TRIGGER = 5;

    uint8 internal constant PENDING_OPEN = 1;
    uint8 internal constant PENDING_CLOSE = 2;
    uint8 internal constant STATUS_PENDING = 1;
    uint8 internal constant STATUS_DONE = 2;

    // ------------------------------------------------------------------ immutables

    IERC20 public immutable usdg;
    IJoinSplitVerifier public immutable joinSplitVerifier;
    IPerpBatchVerifier public immutable batchVerifier;
    IPerpCloseVerifier public immutable closeVerifier;
    IPoseidonT3 internal immutable _h2;
    IPoseidonT4 internal immutable _h3;
    uint64 public immutable GENESIS;
    uint32 public immutable escapeDelay;

    // ------------------------------------------------------------------ roles

    /// @notice Lists markets and sets their bounded parameters, names the operator and the guardian. Cannot touch funds.
    address public admin;
    address public pendingAdmin;
    /// @notice Pauses deposits, new orders and opens. Never closes, withdrawals, settlement of closes or liquidations.
    address public guardian;
    /// @notice Settles batches first; reads order payloads encrypted to `operatorKey`.
    address public operator;
    /// @notice The operator's BabyJubJub public key, packed (Shield format). Order payloads are encrypted to it.
    bytes32 public operatorKey;
    bool public paused;

    // ------------------------------------------------------------------ state

    uint256[TREE_DEPTH] internal _zeros;
    uint256[TREE_DEPTH] internal _filled;
    uint256 internal _lastRoot;
    uint64 internal _rootSeqNow;
    mapping(uint256 root => uint64 seq) internal _rootSeq;
    uint256[] internal _leaves;

    mapping(uint256 nullifier => bool) public nullifierSpent;
    mapping(uint256 tag => bool) public tagSpent;
    mapping(uint256 commitment => Pending) internal _pending;

    MarketParams[] internal _params;
    MarketState[] internal _state;

    /// @notice USDG owed to note holders: unspent cash notes plus collateral of orders not yet opened (an upper bound).
    uint256 public noteSupply;
    /// @notice USDG backing open positions.
    uint256 public positionCollateral;
    /// @notice USDG owned by liquidity providers.
    uint256 public vaultAssets;
    /// @notice Sum of open sizes over every market: the most the vault could have to pay beyond collateral.
    uint256 public reserved;
    uint256 public totalShares;
    mapping(address => uint256) public sharesOf;

    // ------------------------------------------------------------------ errors and events

    error BadParams();
    error NotAdmin();
    error NotGuardian();
    error Paused();
    error UnknownMarket();
    error BadField();
    error BadAmount();
    error BadCiphertext();
    error UnknownRoot();
    error NullifierAlreadySpent(uint256 nullifier);
    error DuplicateNullifier();
    error TagAlreadySpent(uint256 tag);
    error CommitmentExists(uint256 commitment);
    error InvalidProof();
    error TreeFull();
    error StalePrice();
    error BadPrice();
    error BadSlot(uint256 slot);
    error NotReady(uint256 slot);
    error NotSettler();
    error InsufficientLiquidity();
    error OpenInterestCap();
    error Accounting();
    error BadFundingTime();
    error BadRound();

    event AdminProposed(address admin);
    event AdminSet(address admin);
    event GuardianSet(address guardian);
    event OperatorSet(address operator, bytes32 operatorKey);
    event PausedSet(bool paused);
    event MarketSet(uint32 indexed market, MarketParams params);
    event NoteCommitted(uint256 indexed index, uint256 commitment, bytes ciphertext);
    event NullifierSpent(uint256 nullifier);
    event Deposited(address indexed from, uint256 amount, uint256 commitment);
    event Withdrawn(address indexed recipient, uint256 amount, address relayer, uint256 fee);
    event OrderSubmitted(uint256 indexed commitment, uint32 indexed market, uint64 readyAt, bytes payload);
    event CloseSubmitted(uint256 indexed commitment, uint32 indexed market, uint64 readyAt, uint256 tag, bytes payload);
    event BatchSettled(
        uint32 indexed market,
        address indexed settler,
        uint256 price,
        uint256 fundLong,
        uint256 fundShort,
        uint256 kinds,
        uint256[8] inCommit,
        uint256[8] outLeaf,
        uint256[8] tag,
        uint256[8] leafIndex,
        BatchTotals totals,
        uint256 firstLeaf
    );
    event LiquidityAdded(address indexed lp, uint256 assets, uint256 shares);
    event LiquidityRemoved(address indexed lp, uint256 assets, uint256 shares);

    modifier onlyAdmin() {
        if (msg.sender != admin) revert NotAdmin();
        _;
    }

    struct Config {
        address usdg;
        address joinSplitVerifier;
        address batchVerifier;
        address closeVerifier;
        address hasher2;
        address hasher3;
        address admin;
        address guardian;
        address operator;
        bytes32 operatorKey;
        uint32 escapeDelay;
        uint64 genesis;
    }

    constructor(Config memory c) {
        if (
            c.usdg == address(0) || c.joinSplitVerifier == address(0) || c.batchVerifier == address(0)
                || c.closeVerifier == address(0) || c.hasher2 == address(0) || c.hasher3 == address(0) || c.admin == address(0)
                || c.operator == address(0) || c.operatorKey == bytes32(0) || c.escapeDelay < 10 minutes
                || c.escapeDelay > 7 days || c.genesis > block.timestamp
        ) revert BadParams();
        usdg = IERC20(c.usdg);
        joinSplitVerifier = IJoinSplitVerifier(c.joinSplitVerifier);
        batchVerifier = IPerpBatchVerifier(c.batchVerifier);
        closeVerifier = IPerpCloseVerifier(c.closeVerifier);
        _h2 = IPoseidonT3(c.hasher2);
        _h3 = IPoseidonT4(c.hasher3);
        GENESIS = c.genesis;
        escapeDelay = c.escapeDelay;
        admin = c.admin;
        guardian = c.guardian == address(0) ? c.admin : c.guardian;
        operator = c.operator;
        operatorKey = c.operatorKey;
        emit AdminSet(admin);
        emit GuardianSet(guardian);
        emit OperatorSet(operator, operatorKey);

        uint256 z = ZERO_VALUE;
        for (uint32 i; i < TREE_DEPTH; ++i) {
            _zeros[i] = z;
            _filled[i] = z;
            z = _h2.hash2(z, z);
        }
        _setRoot(z);
    }

    // ================================================================== admin

    function proposeAdmin(address next) external onlyAdmin {
        pendingAdmin = next;
        emit AdminProposed(next);
    }

    function acceptAdmin() external {
        if (msg.sender != pendingAdmin || msg.sender == address(0)) revert NotAdmin();
        admin = msg.sender;
        pendingAdmin = address(0);
        emit AdminSet(msg.sender);
    }

    function setGuardian(address g) external onlyAdmin {
        if (g == address(0)) revert BadParams();
        guardian = g;
        emit GuardianSet(g);
    }

    /// @notice Orders already submitted were encrypted to the old key: rotate only once the old operator has drained them.
    function setOperator(address op, bytes32 key) external onlyAdmin {
        if (op == address(0) || key == bytes32(0)) revert BadParams();
        operator = op;
        operatorKey = key;
        emit OperatorSet(op, key);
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

    /// @notice Lists a new market (`market` == marketCount()) or changes an existing one's parameters.
    function setMarket(uint32 market, MarketParams calldata p) external onlyAdmin {
        if (
            p.feed == address(0) || p.maxLeverage == 0 || p.maxLeverage > MAX_LEVERAGE || p.openFeeBps > MAX_FEE_BPS
                || p.closeFeeBps > MAX_FEE_BPS || p.maintBps < MIN_MAINT_BPS || p.maintBps > MAX_MAINT_BPS
                || p.execFee > MAX_EXEC_FEE || p.batchSeconds < MIN_BATCH_SECONDS || p.batchSeconds > MAX_BATCH_SECONDS
                || p.maxOracleAge == 0 || p.maxOracleAge > MAX_ORACLE_AGE || p.maxOiPerSide >= AMOUNT_LIMIT
                // a position at max leverage must start above maintenance after both fees
                || uint256(p.maintBps) + p.openFeeBps + p.closeFeeBps >= BPS / p.maxLeverage
        ) revert BadParams();
        uint8 dec = IChainlinkAggregator(p.feed).decimals();
        if (dec > 18) revert BadParams();
        if (market == _params.length) {
            _params.push(p);
            _state.push();
            _state[market].listed = true;
            _state[market].lastFunding = uint64(block.timestamp);
        } else {
            if (market > _params.length) revert UnknownMarket();
            _accrueFunding(market, uint64(block.timestamp));
            _params[market] = p;
        }
        emit MarketSet(market, p);
    }

    // ================================================================== views

    function marketCount() external view returns (uint256) {
        return _params.length;
    }

    function marketParams(uint32 market) external view returns (MarketParams memory) {
        return _params[market];
    }

    function marketState(uint32 market) external view returns (MarketState memory) {
        return _state[market];
    }

    function pending(uint256 commitment) external view returns (Pending memory) {
        return _pending[commitment];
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

    function currentBatch(uint32 market) public view returns (uint64) {
        return (uint64(block.timestamp) - GENESIS) / _params[market].batchSeconds;
    }

    /// @notice End of the market's current batch: orders submitted now settle at a price taken after this time.
    function currentBatchEnd(uint32 market) public view returns (uint64) {
        return GENESIS + (currentBatch(market) + 1) * _params[market].batchSeconds;
    }

    /// @notice Funding per second (WAD), signed: positive means longs pay.
    function fundingRate(uint32 market) public view returns (int256) {
        if (vaultAssets == 0) return 0;
        MarketState storage s = _state[market];
        int256 skew = int256(uint256(s.longSize)) - int256(uint256(s.shortSize));
        return skew * int256(FUNDING_K) / int256(vaultAssets);
    }

    /// @notice Funding indices as they would be after accrual now, offset-encoded as the circuit reads them.
    function fundingIndices(uint32 market) public view returns (uint256 fundLong, uint256 fundShort) {
        return fundingIndicesAt(market, uint64(block.timestamp));
    }

    /// @notice Funding indices after accrual to time `t` (>= the last accrual), as a settle with `fundingTime = t` uses
    ///         them, provided nothing changes the vault or the open interest before it lands.
    function fundingIndicesAt(uint32 market, uint64 t) public view returns (uint256 fundLong, uint256 fundShort) {
        MarketState storage s = _state[market];
        if (t < s.lastFunding) revert BadFundingTime();
        int256 delta = fundingRate(market) * int256(uint256(t - s.lastFunding));
        fundLong = uint256(int256(FUND_OFFSET) + s.fundLong + delta);
        fundShort = uint256(int256(FUND_OFFSET) + s.fundShort - delta);
    }

    /// @notice The oracle price, 8 decimals, and when it was published. Reverts if stale or out of range.
    function priceOf(uint32 market) public view returns (uint256 price, uint256 updatedAt) {
        return priceAt(market, 0);
    }

    /// @notice The price of round `roundId` (0 = latest). An older round only while its successor is younger than
    ///         ROUND_GRACE. Reverts if stale or out of range.
    function priceAt(uint32 market, uint80 roundId) public view returns (uint256 price, uint256 updatedAt) {
        MarketParams storage p = _params[market];
        IChainlinkAggregator f = IChainlinkAggregator(p.feed);
        int256 answer;
        uint256 at;
        (uint80 latest, int256 lAnswer,, uint256 lAt,) = f.latestRoundData();
        if (roundId == 0 || roundId == latest) {
            (answer, at) = (lAnswer, lAt);
        } else {
            if (roundId > latest) revert BadRound();
            (, answer,, at,) = f.getRoundData(roundId);
            (,,, uint256 nextAt,) = f.getRoundData(roundId + 1);
            if (nextAt == 0 || nextAt + ROUND_GRACE < block.timestamp) revert BadRound();
        }
        if (answer <= 0) revert BadPrice();
        if (at > block.timestamp || block.timestamp - at > p.maxOracleAge) revert StalePrice();
        uint8 dec = IChainlinkAggregator(p.feed).decimals();
        price = dec >= 8 ? uint256(answer) / 10 ** (dec - 8) : uint256(answer) * 10 ** (8 - dec);
        if (price == 0 || price >= AMOUNT_LIMIT) revert BadPrice();
        updatedAt = at;
    }

    /// @notice Open traders' unrealised PnL at each market's last batch price, signed: positive means traders are up.
    function traderPnl() public view returns (int256 pnl) {
        for (uint32 m; m < _state.length; ++m) {
            MarketState storage s = _state[m];
            if (s.markPrice == 0) continue;
            int256 longVal = int256(s.longUnits * s.markPrice / WAD);
            int256 shortVal = int256(s.shortUnits * s.markPrice / WAD);
            pnl += longVal - int256(uint256(s.longSize)) + int256(uint256(s.shortSize)) - shortVal;
        }
    }

    /// @notice What the vault is worth to liquidity providers: its assets minus traders' unrealised gains.
    function vaultValue() public view returns (uint256) {
        int256 v = int256(vaultAssets) - traderPnl();
        return v > 0 ? uint256(v) : 0;
    }

    function freeLiquidity() public view returns (uint256) {
        return vaultAssets > reserved ? vaultAssets - reserved : 0;
    }

    function lpValueOf(address lp) external view returns (uint256) {
        return Math.mulDiv(sharesOf[lp], vaultValue() + 1, totalShares + VIRTUAL_SHARES);
    }

    /// @notice Every USDG this contract owes, which its balance must cover.
    function liabilities() external view returns (uint256) {
        return noteSupply + positionCollateral + vaultAssets;
    }

    function extHashTransfer(address relayer, uint256 fee, bytes calldata ct0, bytes calldata ct1) public view returns (uint256) {
        return _ext(abi.encode(EXT_DOMAIN, block.chainid, address(this), KIND_TRANSFER, relayer, fee, keccak256(ct0), keccak256(ct1)));
    }

    function extHashWithdraw(address recipient, address relayer, uint256 fee, bytes calldata ct0, bytes calldata ct1)
        public
        view
        returns (uint256)
    {
        return _ext(
            abi.encode(EXT_DOMAIN, block.chainid, address(this), KIND_WITHDRAW, recipient, relayer, fee, keccak256(ct0), keccak256(ct1))
        );
    }

    function extHashOpen(uint32 market, address relayer, uint256 fee, bytes calldata ct0, bytes calldata payload)
        public
        view
        returns (uint256)
    {
        return _ext(
            abi.encode(
                EXT_DOMAIN, block.chainid, address(this), KIND_OPEN, uint256(market), relayer, fee, keccak256(ct0), keccak256(payload)
            )
        );
    }

    function extHashClose(uint32 market, address relayer, bytes calldata payload) public view returns (uint256) {
        return _ext(abi.encode(EXT_DOMAIN, block.chainid, address(this), KIND_CLOSE, uint256(market), relayer, keccak256(payload)));
    }

    function _ext(bytes memory enc) internal pure returns (uint256) {
        return uint256(keccak256(enc)) >> 3;
    }

    // ================================================================== cash notes

    /// @notice Deposits USDG as a note for `npk`. The commitment is computed here, so a deposit cannot mint value.
    function deposit(uint256 npk, uint256 amount, bytes calldata ciphertext) external nonReentrant returns (uint256 commitment) {
        if (paused) revert Paused();
        if (amount == 0 || amount >= AMOUNT_LIMIT) revert BadAmount();
        if (npk >= FIELD) revert BadField();
        if (ciphertext.length != NOTE_CIPHERTEXT_BYTES) revert BadCiphertext();
        commitment = _h3.hash3(npk, uint256(uint160(address(usdg))), amount);
        noteSupply += amount;
        usdg.safeTransferFrom(msg.sender, address(this), amount);
        _insert(commitment, ciphertext);
        emit Deposited(msg.sender, amount, commitment);
    }

    /// @notice Private transfer between notes (also merges and splits). `publicAmount` is the relayer fee.
    function transfer(SpendProof calldata p, address relayer, bytes calldata ct0, bytes calldata ct1) external nonReentrant {
        uint256 fee = p.publicAmount;
        _checkCiphertexts(ct0, ct1);
        _spend(p, extHashTransfer(relayer, fee, ct0, ct1));
        _insert(p.commitments[0], ct0);
        _insert(p.commitments[1], ct1);
        _payOut(relayer, fee);
    }

    /// @notice Withdraws `publicAmount` from notes: `fee` to the relayer, the rest to `recipient`. Never paused.
    function withdraw(SpendProof calldata p, address recipient, address relayer, uint256 fee, bytes calldata ct0, bytes calldata ct1)
        external
        nonReentrant
    {
        if (recipient == address(0) || fee > p.publicAmount || p.publicAmount == 0) revert BadAmount();
        _checkCiphertexts(ct0, ct1);
        _spend(p, extHashWithdraw(recipient, relayer, fee, ct0, ct1));
        _insert(p.commitments[0], ct0);
        _insert(p.commitments[1], ct1);
        _payOut(recipient, p.publicAmount - fee);
        _payOut(relayer, fee);
        emit Withdrawn(recipient, p.publicAmount - fee, relayer, fee);
    }

    // ================================================================== orders

    /// @notice Submits a hidden open order: the JoinSplit spends cash notes into a change note (commitments[0], inserted)
    ///         and the order note (commitments[1], held for the batch). `publicAmount` is the relayer fee.
    function submitOpen(SpendProof calldata p, uint32 market, address relayer, bytes calldata ct0, bytes calldata payload)
        external
        nonReentrant
    {
        if (paused) revert Paused();
        if (market >= _params.length) revert UnknownMarket();
        if (payload.length != OPEN_PAYLOAD_BYTES || ct0.length != NOTE_CIPHERTEXT_BYTES) revert BadCiphertext();
        uint256 fee = p.publicAmount;
        _spend(p, extHashOpen(market, relayer, fee, ct0, payload));
        _insert(p.commitments[0], ct0);
        uint64 readyAt = currentBatchEnd(market);
        _register(p.commitments[1], PENDING_OPEN, market, readyAt);
        _payOut(relayer, fee);
        emit OrderSubmitted(p.commitments[1], market, readyAt, payload);
    }

    /// @notice Submits a hidden close request for a position the caller proves it owns. Spends the position's tag now,
    ///         so it can no longer be liquidated or closed twice. Never paused. The execution fee is paid from the payout.
    function submitClose(CloseProof calldata c, uint32 market, address relayer, bytes calldata payload) external nonReentrant {
        if (market >= _params.length) revert UnknownMarket();
        if (payload.length != CLOSE_PAYLOAD_BYTES) revert BadCiphertext();
        if (c.root >= FIELD || c.tag >= FIELD || c.closeCommit >= FIELD) revert BadField();
        if (!isKnownRoot(c.root)) revert UnknownRoot();
        if (tagSpent[c.tag]) revert TagAlreadySpent(c.tag);
        uint256 ext = extHashClose(market, relayer, payload);
        if (!closeVerifier.verify(c.proof, [c.root, c.tag, c.closeCommit, uint256(market), ext])) revert InvalidProof();
        tagSpent[c.tag] = true;
        uint64 readyAt = currentBatchEnd(market);
        _register(c.closeCommit, PENDING_CLOSE, market, readyAt);
        emit CloseSubmitted(c.closeCommit, market, readyAt, c.tag, payload);
    }

    function _register(uint256 commitment, uint8 kind, uint32 market, uint64 readyAt) internal {
        if (commitment == 0 || commitment >= FIELD) revert BadField();
        if (_pending[commitment].status != 0) revert CommitmentExists(commitment);
        _pending[commitment] = Pending({kind: kind, status: STATUS_PENDING, market: market, readyAt: readyAt});
    }

    // ================================================================== settlement

    /// @notice Settles up to 8 slots of one market at the current oracle price. The operator may settle any order whose
    ///         batch has ended; anyone else may settle an order `escapeDelay` after its batch ended, and anyone may
    ///         liquidate. Never paused for closes, refunds and liquidations.
    function settle(BatchProof calldata b) external nonReentrant {
        uint32 m = b.market;
        if (m >= _params.length) revert UnknownMarket();
        MarketParams memory p = _params[m];
        uint64 ft = b.fundingTime == 0 ? uint64(block.timestamp) : b.fundingTime;
        if (ft > block.timestamp || ft + MAX_FUNDING_LAG < block.timestamp) revert BadFundingTime();
        for (uint32 i; i < _state.length; ++i) {
            if (i != m) _accrueFunding(i, uint64(block.timestamp));
        }
        _accrueFunding(m, ft);
        (uint256 price, uint256 updatedAt) = priceAt(m, b.roundId);
        MarketState storage s = _state[m];
        uint256 fundLong = uint256(int256(FUND_OFFSET) + s.fundLong);
        uint256 fundShort = uint256(int256(FUND_OFFSET) + s.fundShort);

        if (!batchVerifier.verify(b.proof, _batchSignals(b, p, price, fundLong, fundShort))) revert InvalidProof();

        uint256 firstLeaf = _leaves.length;
        _applySlots(b, p, updatedAt);
        _book(b.totals, m, p);
        s.markPrice = uint64(price);
        s.lastSettle = uint64(block.timestamp);
        emit BatchSettled(m, msg.sender, price, fundLong, fundShort, b.kinds, b.inCommit, b.outLeaf, b.tag, b.leafIndex, b.totals, firstLeaf);
        _payOut(msg.sender, b.totals.execOut);
    }

    function _batchSignals(BatchProof calldata b, MarketParams memory p, uint256 price, uint256 fundLong, uint256 fundShort)
        internal
        view
        returns (uint256[57] memory sig)
    {
        if (b.kinds >= 1 << (3 * SLOTS)) revert BadField();
        sig[0] = b.market;
        sig[1] = uint256(uint160(address(usdg)));
        sig[2] = price;
        sig[3] = fundLong;
        sig[4] = fundShort;
        sig[5] = p.maxLeverage;
        sig[6] = p.openFeeBps;
        sig[7] = p.closeFeeBps;
        sig[8] = p.maintBps;
        sig[9] = p.execFee;
        sig[10] = b.kinds;
        for (uint256 i; i < SLOTS; ++i) {
            if (b.inCommit[i] >= FIELD || b.outLeaf[i] >= FIELD || b.tag[i] >= FIELD || b.leafIndex[i] >= 1 << TREE_DEPTH) {
                revert BadField();
            }
            sig[11 + i] = b.inCommit[i];
            sig[19 + i] = b.outLeaf[i];
            sig[27 + i] = b.tag[i];
            sig[35 + i] = b.leafIndex[i];
        }
        BatchTotals calldata t = b.totals;
        sig[43] = t.openLong;
        sig[44] = t.openShort;
        sig[45] = t.closeLong;
        sig[46] = t.closeShort;
        sig[47] = t.unitsOpenLong;
        sig[48] = t.unitsOpenShort;
        sig[49] = t.unitsCloseLong;
        sig[50] = t.unitsCloseShort;
        sig[51] = t.collateralIn;
        sig[52] = t.feesIn;
        sig[53] = t.collateralOut;
        sig[54] = t.payoutOut;
        sig[55] = t.execOut;
        sig[56] = t.refundOut;
        // The circuit bounds every total far below this; the check keeps the books' arithmetic safe by itself.
        for (uint256 i = 43; i < 57; ++i) {
            if (sig[i] >= 1 << 160) revert BadField();
        }
    }

    function _applySlots(BatchProof calldata b, MarketParams memory p, uint256 updatedAt) internal {
        bool isOperator = msg.sender == operator;
        for (uint256 i; i < SLOTS; ++i) {
            uint8 kind = uint8((b.kinds >> (3 * i)) & 7);
            if (kind == SLOT_NONE) continue;
            if (kind > SLOT_TRIGGER) revert BadSlot(i);
            if (kind == SLOT_LIQUIDATE || kind == SLOT_TRIGGER) {
                // a position leaf by index: liquidation (no payout) or its own take-profit / stop-loss (payout leaf)
                uint256 idx = b.leafIndex[i];
                if (idx >= _leaves.length || _leaves[idx] != b.inCommit[i]) revert BadSlot(i);
                if (tagSpent[b.tag[i]]) revert TagAlreadySpent(b.tag[i]);
                tagSpent[b.tag[i]] = true;
                if (kind == SLOT_TRIGGER) _insert(b.outLeaf[i], "");
                continue;
            }
            Pending storage o = _pending[b.inCommit[i]];
            uint8 want = kind == SLOT_CLOSE ? PENDING_CLOSE : PENDING_OPEN;
            if (o.status != STATUS_PENDING || o.kind != want || o.market != b.market) revert BadSlot(i);
            if (block.timestamp < o.readyAt) revert NotReady(i);
            if (!isOperator && block.timestamp < uint256(o.readyAt) + escapeDelay) revert NotSettler();
            if (kind == SLOT_OPEN) {
                if (paused) revert Paused();
            }
            if (kind != SLOT_REFUND && p.strictRound && updatedAt < o.readyAt) revert NotReady(i);
            o.status = STATUS_DONE;
            _insert(b.outLeaf[i], "");
        }
    }

    function _book(BatchTotals calldata t, uint32 m, MarketParams memory p) internal {
        MarketState storage s = _state[m];
        // notes: order collateral leaves the notes when it opens; payouts become notes (refunds never left them)
        if (t.collateralIn > noteSupply) revert Accounting();
        noteSupply = noteSupply - t.collateralIn + t.payoutOut;
        // positions
        uint256 pc = positionCollateral + t.collateralIn - t.feesIn;
        if (t.feesIn > t.collateralIn || t.collateralOut > pc) revert Accounting();
        positionCollateral = pc - t.collateralOut;
        // vault: fees and closed collateral in, payouts and execution fees out
        uint256 vin = vaultAssets + t.feesIn + t.collateralOut;
        uint256 vout = t.payoutOut + t.execOut;
        if (vout > vin) revert InsufficientLiquidity();
        vaultAssets = vin - vout;
        // open interest
        uint256 longSize = uint256(s.longSize) + t.openLong;
        uint256 shortSize = uint256(s.shortSize) + t.openShort;
        if (t.closeLong > longSize || t.closeShort > shortSize) revert Accounting();
        longSize -= t.closeLong;
        shortSize -= t.closeShort;
        uint256 longUnits = s.longUnits + t.unitsOpenLong;
        uint256 shortUnits = s.shortUnits + t.unitsOpenShort;
        if (t.unitsCloseLong > longUnits || t.unitsCloseShort > shortUnits) revert Accounting();
        s.longUnits = longUnits - t.unitsCloseLong;
        s.shortUnits = shortUnits - t.unitsCloseShort;
        uint256 res = reserved + t.openLong + t.openShort;
        if (t.closeLong + t.closeShort > res) revert Accounting();
        reserved = res - t.closeLong - t.closeShort;
        if (t.openLong + t.openShort > 0) {
            if ((t.openLong > 0 && longSize > p.maxOiPerSide) || (t.openShort > 0 && shortSize > p.maxOiPerSide)) {
                revert OpenInterestCap();
            }
            if (reserved > vaultAssets) revert InsufficientLiquidity();
        }
        s.longSize = uint128(longSize);
        s.shortSize = uint128(shortSize);
    }

    function _accrueFunding(uint32 m, uint64 t) internal {
        MarketState storage s = _state[m];
        if (t < s.lastFunding) revert BadFundingTime();
        uint256 dt = t - s.lastFunding;
        if (dt == 0) return;
        int256 delta = fundingRate(m) * int256(dt);
        int256 fl = s.fundLong + delta;
        int256 fs = s.fundShort - delta;
        // Far beyond any real rate (years at full skew); keeps the circuit's 110-bit funding range safe.
        if (fl >= MAX_FUND_ABS || fl <= -MAX_FUND_ABS || fs >= MAX_FUND_ABS || fs <= -MAX_FUND_ABS) revert Accounting();
        s.fundLong = fl;
        s.fundShort = fs;
        s.lastFunding = t;
    }

    // ================================================================== liquidity

    /// @notice Adds USDG to the vault at its current value (assets minus traders' unrealised gains).
    function addLiquidity(uint256 assets) external nonReentrant returns (uint256 shares) {
        if (paused) revert Paused();
        if (assets == 0) revert BadAmount();
        _accrueAll();
        shares = Math.mulDiv(assets, totalShares + VIRTUAL_SHARES, vaultValue() + 1);
        if (shares == 0) revert BadAmount();
        vaultAssets += assets;
        totalShares += shares;
        sharesOf[msg.sender] += shares;
        usdg.safeTransferFrom(msg.sender, address(this), assets);
        emit LiquidityAdded(msg.sender, assets, shares);
    }

    /// @notice Removes liquidity at the vault's current value, up to what open positions do not reserve. Never paused.
    function removeLiquidity(uint256 shares) external nonReentrant returns (uint256 assets) {
        if (shares == 0 || shares > sharesOf[msg.sender]) revert BadAmount();
        _accrueAll();
        assets = Math.mulDiv(shares, vaultValue() + 1, totalShares + VIRTUAL_SHARES);
        if (assets > vaultAssets || vaultAssets - assets < reserved) revert InsufficientLiquidity();
        sharesOf[msg.sender] -= shares;
        totalShares -= shares;
        vaultAssets -= assets;
        usdg.safeTransfer(msg.sender, assets);
        emit LiquidityRemoved(msg.sender, assets, shares);
    }

    // ================================================================== internals

    function _spend(SpendProof calldata p, uint256 extHash) internal {
        uint256 n0 = p.nullifiers[0];
        uint256 n1 = p.nullifiers[1];
        if (n0 >= FIELD || n1 >= FIELD || p.commitments[0] >= FIELD || p.commitments[1] >= FIELD || p.root >= FIELD) {
            revert BadField();
        }
        if (p.publicAsset != uint256(uint160(address(usdg)))) revert BadField();
        if (p.publicAmount >= AMOUNT_LIMIT) revert BadAmount();
        if (n0 == n1) revert DuplicateNullifier();
        if (nullifierSpent[n0]) revert NullifierAlreadySpent(n0);
        if (nullifierSpent[n1]) revert NullifierAlreadySpent(n1);
        if (!isKnownRoot(p.root)) revert UnknownRoot();
        uint256[8] memory s = [p.root, n0, n1, p.commitments[0], p.commitments[1], p.publicAsset, p.publicAmount, extHash];
        if (!joinSplitVerifier.verifyProof(p.proof, s)) revert InvalidProof();
        nullifierSpent[n0] = true;
        nullifierSpent[n1] = true;
        emit NullifierSpent(n0);
        emit NullifierSpent(n1);
        if (p.publicAmount > noteSupply) revert Accounting();
        noteSupply -= p.publicAmount;
    }

    function _checkCiphertexts(bytes calldata ct0, bytes calldata ct1) internal pure {
        if (ct0.length != NOTE_CIPHERTEXT_BYTES || ct1.length != NOTE_CIPHERTEXT_BYTES) revert BadCiphertext();
    }

    function _accrueAll() internal {
        for (uint32 m; m < _state.length; ++m) {
            _accrueFunding(m, uint64(block.timestamp));
        }
    }

    function _payOut(address to, uint256 amount) internal {
        if (amount == 0) return;
        if (to == address(0)) revert BadAmount();
        usdg.safeTransfer(to, amount);
    }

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
}

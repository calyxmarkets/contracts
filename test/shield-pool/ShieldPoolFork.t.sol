// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {Test, console2} from "forge-std/Test.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {CalyxShieldPool} from "../../src/shield-pool/CalyxShieldPool.sol";
import {PoseidonT4} from "../../src/shield-pool/PoseidonT4.sol";
import {PoseidonT3} from "../../src/shield-pool/PoseidonT3.sol";
import {V4PoolKey, SpendProof, OrderArgs, Batch, BatchStatus} from "../../src/shield-pool/interfaces/IShieldPoolTypes.sol";
import {IPoolManagerMinimal, IUnlockCallback, V4SwapParams} from "../../src/shield-pool/v4/IPoolManagerMinimal.sol";
import {MockVerifier} from "./Mocks.sol";

/// @notice Moves the real ETH/USDG v4 pool: buys Ethereum with USDG (zeroForOne = false) or sells it.
contract PoolPusher is IUnlockCallback {
    IPoolManagerMinimal internal immutable pm;
    address internal immutable usdg;

    constructor(address pm_, address usdg_) {
        pm = IPoolManagerMinimal(pm_);
        usdg = usdg_;
    }

    receive() external payable {}

    function push(V4PoolKey calldata key, bool zeroForOne, uint256 amountIn) external {
        pm.unlock(abi.encode(key, zeroForOne, amountIn));
    }

    function unlockCallback(bytes calldata data) external returns (bytes memory) {
        (V4PoolKey memory key, bool z, uint256 amountIn) = abi.decode(data, (V4PoolKey, bool, uint256));
        int256 d = pm.swap(
            key,
            V4SwapParams({
                zeroForOne: z,
                amountSpecified: -int256(amountIn),
                sqrtPriceLimitX96: z ? 4295128740 : 1461446703485210103287273052203988822378723970341
            }),
            ""
        );
        int128 a0 = int128(d >> 128);
        int128 a1 = int128(d);
        if (z) {
            pm.settle{value: uint256(uint128(-a0))}();
            pm.take(usdg, address(this), uint256(uint128(a1)));
        } else {
            pm.sync(usdg);
            IERC20(usdg).transfer(address(pm), uint256(uint128(-a1)));
            pm.settle();
            pm.take(address(0), address(this), uint256(uint128(a0)));
        }
        return "";
    }
}

/// @notice Shield on a fork of Robinhood Chain mainnet (4663) with the real PoolManager, ETH/USDG pool, USDG, WETH and
///         Chainlink feeds. Skipped unless ROBINHOOD_MAINNET_RPC is set. The JoinSplit verifier is mocked until the
///         circuits lane lands; everything settlement touches is real. Nothing is sent to mainnet.
contract ShieldPoolForkTest is Test {
    address constant PM = 0x8366a39CC670B4001A1121B8F6A443A643e40951;
    address constant USDG = 0x5fc5360D0400a0Fd4f2af552ADD042D716F1d168;
    address constant WETH = 0x0Bd7D308f8E1639FAb988df18A8011f41EAcAD73;
    address constant ETH_USD = 0x78F3556b67E17Df817D51Ef5a990cDaF09E8d3A9;
    address constant USDG_USD = 0x61B7e5650328764B076A108EFF5fa7282a1B9aD2;
    uint256 constant FIELD = 0x30644E72E131A029B85045B68181585D2833E84879B9709143E1F593F0000001;

    bool internal live;
    CalyxShieldPool internal pool;
    MockVerifier internal verifier;
    uint256 internal nonce = 1;
    address internal user = makeAddr("user");
    address internal treasury = makeAddr("treasury");

    function _key() internal pure returns (V4PoolKey memory) {
        return V4PoolKey({currency0: address(0), currency1: USDG, fee: 500, tickSpacing: 10, hooks: address(0)});
    }

    function setUp() public {
        string memory rpc = vm.envOr("ROBINHOOD_MAINNET_RPC", string(""));
        if (bytes(rpc).length == 0) return;
        vm.createSelectFork(rpc);
        live = true;
        verifier = new MockVerifier();
        pool = new CalyxShieldPool(
            CalyxShieldPool.Config({
                admin: address(this),
                guardian: address(this),
                verifier: address(verifier),
                hasher2: address(new PoseidonT3()),
                hasher3: address(new PoseidonT4()),
                poolManager: PM,
                weth: WETH,
                treasury: treasury,
                feeBps: 10,
                genesis: uint64(block.timestamp)
            })
        );
        pool.listAsset(USDG, USDG_USD);
        pool.listAsset(WETH, ETH_USD);
        pool.listPair(WETH, USDG, _key(), 100, 93_600);
        deal(USDG, user, 1_000_000e6);
        vm.deal(user, 1_000 ether);
        vm.prank(user);
        IERC20(USDG).approve(address(pool), type(uint256).max);
    }

    function _fresh() internal returns (uint256) {
        return uint256(keccak256(abi.encode("f", nonce++))) % FIELD;
    }

    function _ct() internal returns (bytes memory c) {
        c = new bytes(114);
        c[113] = bytes1(uint8(nonce++));
    }

    function _order(address token, uint256 amountIn) internal returns (uint256 id) {
        SpendProof memory p;
        p.root = pool.getLastRoot();
        p.nullifiers = [_fresh(), _fresh()];
        p.commitments = [_fresh(), _fresh()];
        p.publicAsset = uint160(token);
        p.publicAmount = amountIn;
        OrderArgs memory a = OrderArgs({pairId: 0, npkOut: _fresh(), relayer: address(0), fee: 0});
        bytes memory memo = _ct();
        bytes memory c0 = _ct();
        bytes memory c1 = _ct();
        verifier.allow([p.root, p.nullifiers[0], p.nullifiers[1], p.commitments[0], p.commitments[1], p.publicAsset, p.publicAmount, pool.extHashOrder(a, memo, c0, c1)]);
        id = pool.placeOrder(p, a, memo, c0, c1);
    }

    function _shield() internal {
        vm.startPrank(user);
        pool.deposit(USDG, 200_000e6, _fresh(), _ct());
        pool.depositETH{value: 100 ether}(_fresh(), _ct());
        vm.stopPrank();
    }

    function _executorEmpty() internal view {
        address ex = pool.executor();
        assertEq(IERC20(USDG).balanceOf(ex) + IERC20(WETH).balanceOf(ex) + ex.balance, 0, "A-9 executor empty");
    }

    function _oracleUsdgPerEth() internal view returns (uint256) {
        (, int256 e,,,) = IOracle(ETH_USD).latestRoundData();
        (, int256 u,,,) = IOracle(USDG_USD).latestRoundData();
        return uint256(e) * 1e6 / uint256(u); // USDG units per 1 Ethereum
    }

    function test_fork_infrastructure() public view {
        if (!live) return;
        assertEq(block.chainid, 4663);
        assertGt(PM.code.length, 0);
        assertGt(_oracleUsdgPerEth(), 100e6);
    }

    /// M-1 fix: the real feeds answer getRoundData for older rounds of the same phase, which settle walks back over.
    function test_fork_feeds_serve_round_history() public view {
        if (!live) return;
        address[2] memory feeds = [ETH_USD, USDG_USD];
        for (uint256 i; i < 2; ++i) {
            (uint80 r,, , uint256 u,) = IOracle(feeds[i]).latestRoundData();
            assertGt(uint64(r), 1, "aggregator round above 1");
            (uint80 r2, int256 a2,, uint256 u2, uint80 air2) = IOracle(feeds[i]).getRoundData(r - 1);
            assertEq(r2, r - 1);
            assertGt(a2, 0);
            assertLt(u2, u, "older round is older");
            assertGe(air2, r2);
        }
    }

    /// O-6, O-4: USDG-heavy batch, remainder bought Ethereum through the real pool within the bound.
    function test_fork_quote_remainder_settles() public {
        if (!live) return;
        _shield();
        uint64 bid = pool.currentBatchId();
        uint256 buy = _order(USDG, 10_000e6);
        _order(WETH, 1 ether);
        vm.warp(pool.batchEnd(bid));
        uint256 g = gasleft();
        BatchStatus s = pool.settle{gas: 3_000_000}(0, bid);
        console2.log("settle gas (USDG remainder)", g - gasleft());
        assertEq(uint8(s), uint8(BatchStatus.Settled));
        Batch memory b = pool.batch(0, bid);
        uint256 px = _oracleUsdgPerEth();
        // buyers' Ethereum: at least the oracle value of 10,000 USDG minus 1 % and the 0.1 % fee
        uint256 floorEth = uint256(10_000e6) * 1e18 / px * 9_890 / 10_000;
        assertGe(b.totalOut[1], floorEth, "bound");
        (, uint256 amt,, uint256 ref) = pool.claimable(buy);
        assertEq(ref, 0, "fully filled");
        assertEq(amt, b.totalOut[1]);
        _executorEmpty();
        uint256[] memory ids = new uint256[](2);
        ids[0] = 0;
        ids[1] = 1;
        pool.claim(ids);
    }

    /// O-6: Ethereum-heavy batch, remainder sold for USDG through the real pool.
    function test_fork_base_remainder_settles() public {
        if (!live) return;
        _shield();
        uint64 bid = pool.currentBatchId();
        _order(WETH, 5 ether);
        _order(USDG, 1_000e6);
        vm.warp(pool.batchEnd(bid));
        uint256 g = gasleft();
        BatchStatus s = pool.settle{gas: 3_000_000}(0, bid);
        console2.log("settle gas (Ethereum remainder)", g - gasleft());
        assertEq(uint8(s), uint8(BatchStatus.Settled));
        Batch memory b = pool.batch(0, bid);
        uint256 floorUsdg = 5 * _oracleUsdgPerEth() * 9_890 / 10_000;
        assertGe(b.totalOut[0], floorUsdg, "bound");
        _executorEmpty();
    }

    /// O-7 (SPEC 2.2.0): a pool pushed beyond the bound before settlement fills nothing; the batch settles and the
    ///      whole remainder goes back to its side.
    function test_fork_hostile_move_zero_fill_refunds() public {
        if (!live) return;
        _shield();
        uint64 bid = pool.currentBatchId();
        uint256 buy = _order(USDG, 20_000e6);
        vm.warp(pool.batchEnd(bid));
        PoolPusher pusher = new PoolPusher(PM, USDG);
        deal(USDG, address(pusher), 3_000_000e6);
        pusher.push(_key(), false, 3_000_000e6); // buys Ethereum hard: the pool now prices it well above the oracle
        uint256 before = IERC20(USDG).balanceOf(address(pool));
        BatchStatus s = pool.settle{gas: 3_000_000}(0, bid);
        assertEq(uint8(s), uint8(BatchStatus.Settled));
        assertEq(IERC20(USDG).balanceOf(address(pool)), before, "nothing left the pool");
        (, uint256 out, address rt, uint256 ref) = pool.claimable(buy);
        assertEq(out, 0);
        assertEq(rt, USDG);
        assertEq(ref, 20_000e6);
        _executorEmpty();
    }

    /// H-1 fix: a batch larger than the pool's in-range depth fills up to the bound and refunds the rest; the filled
    /// part is priced no worse than the bound.
    function test_fork_large_batch_partial_fill() public {
        if (!live) return;
        deal(USDG, user, 50_000_000e6);
        vm.prank(user);
        pool.deposit(USDG, 40_000_000e6, _fresh(), _ct());
        uint64 bid = pool.currentBatchId();
        uint256 id = _order(USDG, 40_000_000e6);
        vm.warp(pool.batchEnd(bid));
        BatchStatus s = pool.settle{gas: 3_000_000}(0, bid);
        assertEq(uint8(s), uint8(BatchStatus.Settled));
        Batch memory b = pool.batch(0, bid);
        uint256 used = 40_000_000e6 - b.refundIn[1];
        console2.log("filled USDG", used / 1e6, "refunded USDG", uint256(b.refundIn[1]) / 1e6);
        assertGt(used, 0, "something filled");
        assertGt(b.refundIn[1], 0, "the rest refunded");
        // filled part: at least the oracle value minus 1 % and the 0.1 % fee
        uint256 floorEth = used * 1e18 / _oracleUsdgPerEth() * 9_890 / 10_000;
        assertGe(b.totalOut[1], floorEth, "bound on the filled part");
        (, uint256 out,, uint256 ref) = pool.claimable(id);
        assertEq(out, b.totalOut[1]);
        assertEq(ref, b.refundIn[1]);
        _executorEmpty();
    }
}

interface IOracle {
    function latestRoundData() external view returns (uint80, int256, uint256, uint256, uint80);
    function getRoundData(uint80) external view returns (uint80, int256, uint256, uint256, uint80);
}

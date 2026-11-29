// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {Test} from "forge-std/Test.sol";
import {CalyxShieldPool} from "../../src/shield-pool/CalyxShieldPool.sol";
import {PoseidonT4} from "../../src/shield-pool/PoseidonT4.sol";
import {PoseidonT3} from "../../src/shield-pool/PoseidonT3.sol";
import {
    V4PoolKey, SpendProof, WithdrawArgs, OrderArgs, Batch, BatchStatus, Order
} from "../../src/shield-pool/interfaces/IShieldPoolTypes.sol";
import {MockToken, MockWETH, MockVerifier, MockFeed, MockPoolManager} from "./Mocks.sol";

abstract contract ShieldPoolBase is Test {
    uint256 internal constant FIELD = 0x30644E72E131A029B85045B68181585D2833E84879B9709143E1F593F0000001;

    CalyxShieldPool internal pool;
    PoseidonT3 internal h2;
    PoseidonT4 internal h3;
    MockVerifier internal verifier;
    MockPoolManager internal pm;
    MockToken internal usdg;
    MockWETH internal weth;
    MockFeed internal ethFeed;
    MockFeed internal usdgFeed;

    address internal admin = makeAddr("admin");
    address internal guardian = makeAddr("guardian");
    address internal treasury = makeAddr("treasury");
    address internal alice = makeAddr("alice");
    address internal bob = makeAddr("bob");
    address internal relayer = makeAddr("relayer");

    uint64 internal genesis;
    uint256 internal nonce = 1;
    uint256 internal constant FEE = 10;

    function setUp() public virtual {
        vm.warp(1_800_000_000);
        h2 = new PoseidonT3();
        h3 = new PoseidonT4();
        verifier = new MockVerifier();
        pm = new MockPoolManager();
        usdg = new MockToken("USDG", 6);
        weth = new MockWETH();
        ethFeed = new MockFeed(8, 2000e8);
        usdgFeed = new MockFeed(8, 1e8);
        genesis = uint64(block.timestamp);
        pool = new CalyxShieldPool(
            CalyxShieldPool.Config({
                admin: admin,
                guardian: guardian,
                verifier: address(verifier),
                hasher2: address(h2),
                hasher3: address(h3),
                poolManager: address(pm),
                weth: address(weth),
                treasury: treasury,
                feeBps: uint16(FEE),
                genesis: genesis
            })
        );
        vm.startPrank(admin);
        pool.listAsset(address(usdg), address(usdgFeed));
        pool.listAsset(address(weth), address(ethFeed));
        pool.listPair(address(weth), address(usdg), _key(), 100, 93_600);
        vm.stopPrank();

        // DEX price equals the oracle: 2,000 USDG (6 dec) per 1e18 wei.
        pm.setPrice(2000e6, 1e18);
        usdg.mint(address(pm), 1e15);
        vm.deal(address(pm), 1e24);

        usdg.mint(alice, 1e15);
        usdg.mint(bob, 1e15);
        vm.deal(alice, 1e24);
        vm.deal(bob, 1e24);
        vm.prank(alice);
        usdg.approve(address(pool), type(uint256).max);
        vm.prank(bob);
        usdg.approve(address(pool), type(uint256).max);
    }

    function _key() internal view returns (V4PoolKey memory) {
        return V4PoolKey({currency0: address(0), currency1: address(usdg), fee: 500, tickSpacing: 10, hooks: address(0)});
    }

    function _ct() internal returns (bytes memory c) {
        c = new bytes(114);
        c[0] = 0x02;
        c[113] = bytes1(uint8(nonce++));
    }

    function _fresh() internal returns (uint256) {
        return uint256(keccak256(abi.encode("x", nonce++))) % FIELD;
    }

    function _proof(uint256 asset, uint256 amount) internal returns (SpendProof memory p) {
        p.root = pool.getLastRoot();
        p.nullifiers = [_fresh(), _fresh()];
        p.commitments = [_fresh(), _fresh()];
        p.publicAsset = asset;
        p.publicAmount = amount;
    }

    function _signals(SpendProof memory p, uint256 ext) internal pure returns (uint256[8] memory s) {
        s = [p.root, p.nullifiers[0], p.nullifiers[1], p.commitments[0], p.commitments[1], p.publicAsset, p.publicAmount, ext];
    }

    function _allow(SpendProof memory p, uint256 ext) internal {
        verifier.allow(_signals(p, ext));
    }

    function _depositUsdg(address who, uint96 amount) internal returns (uint256 leaf) {
        vm.prank(who);
        leaf = pool.deposit(address(usdg), amount, _fresh(), _ct());
    }

    function _depositEth(address who, uint256 amount) internal returns (uint256 leaf) {
        vm.prank(who);
        leaf = pool.depositETH{value: amount}(_fresh(), _ct());
    }

    /// @dev Places an order with a fresh proof the mock verifier accepts. Returns the order id.
    function _order(address token, uint256 amountIn, address rel, uint256 fee) internal returns (uint256 id) {
        SpendProof memory p = _proof(uint160(token), amountIn + fee);
        OrderArgs memory a = OrderArgs({pairId: 0, npkOut: _fresh(), relayer: rel, fee: fee});
        bytes memory memo = _ct();
        bytes memory c0 = _ct();
        bytes memory c1 = _ct();
        _allow(p, pool.extHashOrder(a, memo, c0, c1));
        id = pool.placeOrder(p, a, memo, c0, c1);
    }

    function _toEnd() internal {
        vm.warp(pool.batchEnd(pool.currentBatchId()));
    }

    function _withdraw(address token, uint256 amount, address to, bool unwrap, address rel, uint256 fee) internal {
        SpendProof memory p = _proof(uint160(token), amount + fee);
        WithdrawArgs memory a = WithdrawArgs({recipient: to, unwrap: unwrap, amount: amount, relayer: rel, fee: fee});
        bytes memory c0 = _ct();
        bytes memory c1 = _ct();
        _allow(p, pool.extHashWithdraw(a, c0, c1));
        pool.withdraw(p, a, c0, c1);
    }
}

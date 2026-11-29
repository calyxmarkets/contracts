// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {ShieldPoolBase} from "./ShieldPoolBase.sol";
import {CalyxShieldPool} from "../../src/shield-pool/CalyxShieldPool.sol";
import {CalyxShieldExecutor} from "../../src/shield-pool/CalyxShieldExecutor.sol";
import {ICalyxShieldPool} from "../../src/shield-pool/interfaces/ICalyxShieldPool.sol";
import {ICalyxShieldExecutor} from "../../src/shield-pool/interfaces/ICalyxShieldExecutor.sol";
import {
    V4PoolKey, SpendProof, WithdrawArgs, OrderArgs, Batch, BatchStatus, Order
} from "../../src/shield-pool/interfaces/IShieldPoolTypes.sol";
import {MockToken, MockFeed} from "./Mocks.sol";

contract RefuseEth {
    receive() external payable {
        revert("no");
    }
}

contract ReenterOnEth {
    CalyxShieldPool internal immutable p;

    constructor(CalyxShieldPool p_) {
        p = p_;
    }

    receive() external payable {
        p.claim(new uint256[](0));
    }
}

contract CalyxShieldPoolTest is ShieldPoolBase {
    // ================================================================== constants and constructor

    function test_constants() public view {
        assertEq(pool.FIELD(), FIELD);
        assertEq(pool.TREE_DEPTH(), 32);
        assertEq(pool.ROOT_HISTORY(), 1000);
        assertEq(pool.CIPHERTEXT_BYTES(), 114);
        assertEq(pool.BATCH_SECONDS(), 600);
        assertEq(pool.FEE_BPS(), FEE);
        assertEq(pool.ZERO_VALUE(), uint256(keccak256("calyx-shield-pool")) % FIELD);
        assertEq(CalyxShieldExecutor(payable(pool.executor())).pool(), address(pool));
    }

    function test_poseidonT4_matches_circomlib_vector() public view {
        // circomlibjs poseidon([1, 2, 3])
        assertEq(h3.hash3(1, 2, 3), 0x0e7732d89e6939c0ff03d5e58dab6302f3230e269dc5b968f725df34ab36d732);
    }

    function test_constructor_rejects_fee_above_ceiling() public {
        CalyxShieldPool.Config memory c = CalyxShieldPool.Config({
            admin: admin,
            guardian: guardian,
            verifier: address(verifier),
            hasher2: address(h2),
            hasher3: address(h3),
            poolManager: address(pm),
            weth: address(weth),
            treasury: treasury,
            feeBps: 51,
            genesis: genesis
        });
        vm.expectRevert(ICalyxShieldPool.BadParams.selector);
        new CalyxShieldPool(c);
        c.feeBps = 10;
        c.treasury = address(0);
        vm.expectRevert(ICalyxShieldPool.BadParams.selector);
        new CalyxShieldPool(c);
    }

    // ================================================================== deposit (A-3, N-7, H-1, H-4)

    function test_deposit_inserts_pool_computed_commitment() public {
        uint256 npk = _fresh();
        uint256 bal = usdg.balanceOf(address(pool));
        vm.prank(alice);
        uint256 leaf = pool.deposit(address(usdg), 137_500_000, npk, _ct());
        assertEq(leaf, 0);
        assertEq(usdg.balanceOf(address(pool)) - bal, 137_500_000);
        uint256[] memory l = pool.getLeaves(0, 10);
        assertEq(l.length, 1);
        assertEq(l[0], h3.hash3(npk, uint160(address(usdg)), 137_500_000));
        assertEq(pool.nextLeafIndex(), 1);
    }

    function test_deposit_checks() public {
        vm.startPrank(alice);
        vm.expectRevert(abi.encodeWithSelector(ICalyxShieldPool.NotListed.selector, address(0xbeef)));
        pool.deposit(address(0xbeef), 1, 1, _ct());
        vm.expectRevert(ICalyxShieldPool.AmountZero.selector);
        pool.deposit(address(usdg), 0, 1, _ct());
        vm.expectRevert(ICalyxShieldPool.BadField.selector);
        pool.deposit(address(usdg), 1, FIELD, _ct());
        vm.expectRevert(ICalyxShieldPool.BadCiphertext.selector);
        pool.deposit(address(usdg), 1, 1, new bytes(113));
        vm.stopPrank();
    }

    function test_deposit_fee_on_transfer_refused() public {
        MockToken t = new MockToken("FOT", 18);
        vm.prank(admin);
        pool.listAsset(address(t), address(usdgFeed));
        t.mint(alice, 1e18);
        t.setTransferFee(100);
        vm.startPrank(alice);
        t.approve(address(pool), 1e18);
        vm.expectRevert(ICalyxShieldPool.WrongAmount.selector);
        pool.deposit(address(t), 1e18, 1, _ct());
        vm.stopPrank();
    }

    function test_depositETH_wraps() public {
        uint256 npk = _fresh();
        vm.prank(alice);
        pool.depositETH{value: 1.5 ether}(npk, _ct());
        assertEq(weth.balanceOf(address(pool)), 1.5 ether);
        assertEq(pool.getLeaves(0, 1)[0], h3.hash3(npk, uint160(address(weth)), 1.5 ether));
    }

    function test_depositETH_checks() public {
        vm.startPrank(alice);
        vm.expectRevert(ICalyxShieldPool.AmountZero.selector);
        pool.depositETH{value: 0}(1, _ct());
        vm.deal(alice, 2 ** 97);
        vm.expectRevert(ICalyxShieldPool.AmountTooLarge.selector);
        pool.depositETH{value: 2 ** 96}(1, _ct());
        vm.stopPrank();
    }

    function test_pause_stops_deposits_and_orders_only() public {
        _depositUsdg(alice, 100e6);
        vm.prank(guardian);
        pool.pause();
        vm.prank(alice);
        vm.expectRevert(ICalyxShieldPool.Paused.selector);
        pool.deposit(address(usdg), 1, 1, _ct());
        vm.prank(alice);
        vm.expectRevert(ICalyxShieldPool.Paused.selector);
        pool.depositETH{value: 1}(1, _ct());

        SpendProof memory p = _proof(uint160(address(usdg)), 5e6);
        OrderArgs memory a = OrderArgs({pairId: 0, npkOut: 1, relayer: address(0), fee: 0});
        bytes memory memo = _ct();
        bytes memory c0 = _ct();
        bytes memory c1 = _ct();
        _allow(p, pool.extHashOrder(a, memo, c0, c1));
        vm.expectRevert(ICalyxShieldPool.Paused.selector);
        pool.placeOrder(p, a, memo, c0, c1);

        // S-5: withdraw and transfer still work while paused
        _withdraw(address(usdg), 10e6, bob, false, address(0), 0);
        SpendProof memory t = _proof(0, 0);
        bytes memory d0 = _ct();
        bytes memory d1 = _ct();
        _allow(t, pool.extHashTransfer(address(0), 0, d0, d1));
        pool.transfer(t, address(0), 0, d0, d1);
    }

    // ================================================================== tree (N-3, N-9, N-10)

    function _naiveRoot(uint256[] memory leaves) internal view returns (uint256) {
        uint256 z = pool.ZERO_VALUE();
        uint256 n = leaves.length;
        uint256[] memory level = leaves;
        for (uint256 d; d < 32; ++d) {
            uint256 m = (n + 1) / 2;
            if (m == 0) m = 1;
            uint256[] memory next = new uint256[](m);
            for (uint256 i; i < m; ++i) {
                uint256 l = 2 * i < n ? level[2 * i] : z;
                uint256 r = 2 * i + 1 < n ? level[2 * i + 1] : z;
                next[i] = h2.hash2(l, r);
            }
            level = next;
            n = m;
            z = h2.hash2(z, z);
        }
        return level[0];
    }

    function test_tree_root_matches_naive_reference() public {
        assertEq(pool.getLastRoot(), _naiveRoot(new uint256[](0)));
        for (uint256 i; i < 5; ++i) {
            _depositUsdg(alice, uint96(i + 1));
            assertEq(pool.getLastRoot(), _naiveRoot(pool.getLeaves(0, 100)));
        }
    }

    function test_root_history_window() public {
        uint256 r0 = pool.getLastRoot();
        assertTrue(pool.isKnownRoot(r0));
        assertFalse(pool.isKnownRoot(0));
        assertFalse(pool.isKnownRoot(12345));
        for (uint256 i; i < 999; ++i) _depositUsdg(alice, 1);
        assertTrue(pool.isKnownRoot(r0)); // 999 newer roots: still inside the 1,000-root window
        _depositUsdg(alice, 1);
        assertFalse(pool.isKnownRoot(r0));
    }

    function test_getLeaves_bounds() public {
        _depositUsdg(alice, 1);
        _depositUsdg(alice, 2);
        assertEq(pool.getLeaves(1, 5).length, 1);
        assertEq(pool.getLeaves(2, 5).length, 0);
        assertEq(pool.getLeaves(0, type(uint256).max).length, 2);
    }

    // ================================================================== transfer (B-1..B-4, N-1, N-2, N-8)

    function test_transfer_hidden_asset() public {
        _depositUsdg(alice, 100e6);
        SpendProof memory p = _proof(0, 0);
        bytes memory c0 = _ct();
        bytes memory c1 = _ct();
        _allow(p, pool.extHashTransfer(address(0), 0, c0, c1));
        uint256 before = pool.nextLeafIndex();
        pool.transfer(p, address(0), 0, c0, c1);
        assertEq(pool.nextLeafIndex(), before + 2);
        assertTrue(pool.nullifierSpent(p.nullifiers[0]));
        assertTrue(pool.nullifierSpent(p.nullifiers[1]));
        assertEq(pool.getLeaves(before, 2)[1], p.commitments[1]);
    }

    function test_transfer_with_relayer_fee() public {
        _depositUsdg(alice, 100e6);
        SpendProof memory p = _proof(uint160(address(usdg)), 1e6);
        bytes memory c0 = _ct();
        bytes memory c1 = _ct();
        _allow(p, pool.extHashTransfer(relayer, 1e6, c0, c1));
        pool.transfer(p, relayer, 1e6, c0, c1);
        assertEq(usdg.balanceOf(relayer), 1e6);
    }

    function test_transfer_checks() public {
        _depositUsdg(alice, 100e6);
        bytes memory c0 = _ct();
        bytes memory c1 = _ct();
        SpendProof memory p = _proof(0, 0);
        vm.expectRevert(ICalyxShieldPool.FeeWithoutRelayer.selector);
        pool.transfer(p, address(0), 1, c0, c1);
        vm.expectRevert(ICalyxShieldPool.BadPublicAmount.selector);
        pool.transfer(p, relayer, 1, c0, c1);
        p.publicAsset = uint160(address(usdg));
        vm.expectRevert(ICalyxShieldPool.BadPublicAsset.selector);
        pool.transfer(p, address(0), 0, c0, c1);
        p.publicAsset = uint160(address(0xbeef));
        p.publicAmount = 1;
        vm.expectRevert(ICalyxShieldPool.BadPublicAsset.selector);
        pool.transfer(p, relayer, 1, c0, c1);
        p.publicAsset = 0;
        p.publicAmount = 0;
        vm.expectRevert(ICalyxShieldPool.BadCiphertext.selector);
        pool.transfer(p, address(0), 0, c0, new bytes(0));
        vm.expectRevert(ICalyxShieldPool.InvalidProof.selector);
        pool.transfer(p, address(0), 0, c0, c1);
    }

    function test_spend_field_and_root_checks() public {
        _depositUsdg(alice, 100e6);
        bytes memory c0 = _ct();
        bytes memory c1 = _ct();
        SpendProof memory p = _proof(0, 0);
        p.nullifiers[1] = FIELD;
        vm.expectRevert(ICalyxShieldPool.BadField.selector);
        pool.transfer(p, address(0), 0, c0, c1);
        p = _proof(0, 0);
        p.commitments[0] = FIELD;
        vm.expectRevert(ICalyxShieldPool.BadField.selector);
        pool.transfer(p, address(0), 0, c0, c1);
        p = _proof(0, 0);
        p.nullifiers[1] = p.nullifiers[0];
        vm.expectRevert(ICalyxShieldPool.DuplicateNullifier.selector);
        pool.transfer(p, address(0), 0, c0, c1);
        p = _proof(0, 0);
        p.root = 777;
        _allow(p, pool.extHashTransfer(address(0), 0, c0, c1));
        vm.expectRevert(ICalyxShieldPool.UnknownRoot.selector);
        pool.transfer(p, address(0), 0, c0, c1);
    }

    function test_nullifier_once_across_kinds() public {
        _depositUsdg(alice, 100e6);
        SpendProof memory p = _proof(0, 0);
        bytes memory c0 = _ct();
        bytes memory c1 = _ct();
        _allow(p, pool.extHashTransfer(address(0), 0, c0, c1));
        pool.transfer(p, address(0), 0, c0, c1);
        // same nullifier in a withdraw
        SpendProof memory w = _proof(uint160(address(usdg)), 1e6);
        w.nullifiers[1] = p.nullifiers[1];
        WithdrawArgs memory a = WithdrawArgs({recipient: bob, unwrap: false, amount: 1e6, relayer: address(0), fee: 0});
        _allow(w, pool.extHashWithdraw(a, c0, c1));
        vm.expectRevert(abi.encodeWithSelector(ICalyxShieldPool.NullifierAlreadySpent.selector, p.nullifiers[1]));
        pool.withdraw(w, a, c0, c1);
        // and in an order
        SpendProof memory o = _proof(uint160(address(usdg)), 1e6);
        o.nullifiers[0] = p.nullifiers[0];
        OrderArgs memory oa = OrderArgs({pairId: 0, npkOut: 1, relayer: address(0), fee: 0});
        _allow(o, pool.extHashOrder(oa, c0, c0, c1));
        vm.expectRevert(abi.encodeWithSelector(ICalyxShieldPool.NullifierAlreadySpent.selector, p.nullifiers[0]));
        pool.placeOrder(o, oa, c0, c0, c1);
    }

    function test_binding_kind_tag() public {
        _depositUsdg(alice, 100e6);
        bytes memory c0 = _ct();
        bytes memory c1 = _ct();
        // a proof whose extHash is the transfer's cannot be used as a withdraw with the same fields
        SpendProof memory p = _proof(uint160(address(usdg)), 1e6);
        _allow(p, pool.extHashTransfer(relayer, 1e6, c0, c1));
        WithdrawArgs memory a = WithdrawArgs({recipient: relayer, unwrap: false, amount: 1e6, relayer: address(0), fee: 0});
        vm.expectRevert(ICalyxShieldPool.InvalidProof.selector);
        pool.withdraw(p, a, c0, c1);
    }

    function test_binding_every_withdraw_argument() public {
        _depositUsdg(alice, 100e6);
        bytes memory c0 = _ct();
        bytes memory c1 = _ct();
        SpendProof memory p = _proof(uint160(address(weth)), 2e6);
        _depositEth(alice, 1 ether);
        p.root = pool.getLastRoot();
        WithdrawArgs memory a = WithdrawArgs({recipient: bob, unwrap: false, amount: 1e6, relayer: relayer, fee: 1e6});
        _allow(p, pool.extHashWithdraw(a, c0, c1));

        WithdrawArgs memory b = WithdrawArgs({recipient: alice, unwrap: false, amount: 1e6, relayer: relayer, fee: 1e6});
        vm.expectRevert(ICalyxShieldPool.InvalidProof.selector);
        pool.withdraw(p, b, c0, c1);
        b = WithdrawArgs({recipient: bob, unwrap: true, amount: 1e6, relayer: relayer, fee: 1e6});
        vm.expectRevert(ICalyxShieldPool.InvalidProof.selector);
        pool.withdraw(p, b, c0, c1);
        b = WithdrawArgs({recipient: bob, unwrap: false, amount: 1e6, relayer: alice, fee: 1e6});
        vm.expectRevert(ICalyxShieldPool.InvalidProof.selector);
        pool.withdraw(p, b, c0, c1);
        b = WithdrawArgs({recipient: bob, unwrap: false, amount: 1.5e6, relayer: relayer, fee: 0.5e6});
        vm.expectRevert(ICalyxShieldPool.InvalidProof.selector);
        pool.withdraw(p, b, c0, c1);
        vm.expectRevert(ICalyxShieldPool.InvalidProof.selector);
        pool.withdraw(p, a, c1, c0);

        pool.withdraw(p, a, c0, c1);
        assertEq(weth.balanceOf(bob), 1e6);
        assertEq(weth.balanceOf(relayer), 1e6);
    }

    function test_binding_chain_id() public {
        _depositUsdg(alice, 100e6);
        bytes memory c0 = _ct();
        bytes memory c1 = _ct();
        SpendProof memory p = _proof(0, 0);
        _allow(p, pool.extHashTransfer(address(0), 0, c0, c1));
        vm.chainId(1);
        vm.expectRevert(ICalyxShieldPool.InvalidProof.selector);
        pool.transfer(p, address(0), 0, c0, c1);
    }

    function test_extHash_is_in_field() public {
        bytes memory c0 = _ct();
        assertLt(pool.extHashTransfer(relayer, type(uint256).max, c0, c0), 2 ** 253);
    }

    function testFuzz_binding_order_arguments(uint256 pairId, uint256 npkOut, address rel, uint256 fee, uint8 which) public {
        bytes memory memo = _ct();
        bytes memory c0 = _ct();
        bytes memory c1 = _ct();
        OrderArgs memory a = OrderArgs({pairId: pairId, npkOut: npkOut, relayer: rel, fee: fee});
        uint256 base = pool.extHashOrder(a, memo, c0, c1);
        OrderArgs memory b = OrderArgs({pairId: pairId, npkOut: npkOut, relayer: rel, fee: fee});
        which = which % 5;
        if (which == 0) b.pairId = pairId ^ 1;
        if (which == 1) b.npkOut = npkOut ^ 1;
        if (which == 2) b.relayer = address(uint160(rel) ^ 1);
        if (which == 3) b.fee = fee ^ 1;
        if (which == 4) memo[5] = 0x01;
        assertTrue(pool.extHashOrder(b, memo, c0, c1) != base);
    }

    // ================================================================== withdraw (A-5, H-2, H-3)

    function test_withdraw_pays_recipient_and_relayer() public {
        _depositUsdg(alice, 100e6);
        uint256 bal = usdg.balanceOf(address(pool));
        _withdraw(address(usdg), 40e6, bob, false, relayer, 2e6);
        assertEq(usdg.balanceOf(bob), 1e15 + 40e6);
        assertEq(usdg.balanceOf(relayer), 2e6);
        assertEq(bal - usdg.balanceOf(address(pool)), 42e6);
    }

    function test_withdraw_unwrap_pays_eth() public {
        _depositEth(alice, 1 ether);
        address to = makeAddr("eth-to");
        _withdraw(address(weth), 0.4 ether, to, true, relayer, 0.01 ether);
        assertEq(to.balance, 0.4 ether);
        assertEq(weth.balanceOf(relayer), 0.01 ether);
        assertEq(weth.balanceOf(address(pool)), 0.59 ether);
    }

    function test_withdraw_checks() public {
        _depositUsdg(alice, 100e6);
        bytes memory c0 = _ct();
        bytes memory c1 = _ct();
        SpendProof memory p = _proof(uint160(address(usdg)), 10e6);
        WithdrawArgs memory a = WithdrawArgs({recipient: bob, unwrap: true, amount: 10e6, relayer: address(0), fee: 0});
        vm.expectRevert(ICalyxShieldPool.UnwrapNotWeth.selector);
        pool.withdraw(p, a, c0, c1);
        a.unwrap = false;
        a.fee = 1;
        vm.expectRevert(ICalyxShieldPool.FeeWithoutRelayer.selector);
        pool.withdraw(p, a, c0, c1);
        a.fee = 0;
        a.amount = 0;
        vm.expectRevert(ICalyxShieldPool.AmountZero.selector);
        pool.withdraw(p, a, c0, c1);
        a.amount = 9e6;
        vm.expectRevert(ICalyxShieldPool.BadPublicAmount.selector);
        pool.withdraw(p, a, c0, c1);
        a.amount = 10e6;
        a.recipient = address(0);
        vm.expectRevert(ICalyxShieldPool.BadParams.selector);
        pool.withdraw(p, a, c0, c1);
    }

    function test_withdraw_to_eth_refuser_reverts_only_itself() public {
        _depositEth(alice, 1 ether);
        address to = address(new RefuseEth());
        bytes memory c0 = _ct();
        bytes memory c1 = _ct();
        SpendProof memory p = _proof(uint160(address(weth)), 0.5 ether);
        WithdrawArgs memory a = WithdrawArgs({recipient: to, unwrap: true, amount: 0.5 ether, relayer: address(0), fee: 0});
        _allow(p, pool.extHashWithdraw(a, c0, c1));
        vm.expectRevert(ICalyxShieldPool.PayoutFailed.selector);
        pool.withdraw(p, a, c0, c1);
        assertFalse(pool.nullifierSpent(p.nullifiers[0]));
        assertEq(weth.balanceOf(address(pool)), 1 ether);
    }

    function test_withdraw_reentry_blocked() public {
        _depositEth(alice, 1 ether);
        address to = address(new ReenterOnEth(pool));
        bytes memory c0 = _ct();
        bytes memory c1 = _ct();
        SpendProof memory p = _proof(uint160(address(weth)), 0.5 ether);
        WithdrawArgs memory a = WithdrawArgs({recipient: to, unwrap: true, amount: 0.5 ether, relayer: address(0), fee: 0});
        _allow(p, pool.extHashWithdraw(a, c0, c1));
        vm.expectRevert(ICalyxShieldPool.PayoutFailed.selector);
        pool.withdraw(p, a, c0, c1);
    }

    function test_receive_only_from_weth() public {
        vm.prank(alice);
        (bool ok,) = address(pool).call{value: 1}("");
        assertFalse(ok);
    }

    // ================================================================== orders (S-2)

    function test_order_joins_open_batch() public {
        _depositUsdg(alice, 1000e6);
        vm.warp(block.timestamp + 1234);
        uint64 bid = pool.currentBatchId();
        uint256 id = _order(address(usdg), 500e6, relayer, 1e6);
        Order memory o = pool.order(id);
        assertEq(o.batchId, bid);
        assertEq(o.dir, 1);
        assertEq(o.amountIn, 500e6);
        Batch memory b = pool.batch(0, bid);
        assertEq(b.totalIn[1], 500e6);
        assertEq(b.orderCount[1], 1);
        assertEq(usdg.balanceOf(relayer), 1e6);
        assertEq(uint8(b.status), uint8(BatchStatus.Open));
        // the window boundary moves the next order to the next batch
        vm.warp(pool.batchEnd(bid));
        uint256 id2 = _order(address(usdg), 1e6, address(0), 0);
        assertEq(pool.order(id2).batchId, bid + 1);
    }

    function test_order_checks() public {
        bytes memory memo = _ct();
        bytes memory c0 = _ct();
        bytes memory c1 = _ct();
        SpendProof memory p = _proof(uint160(address(usdg)), 10e6);
        OrderArgs memory a = OrderArgs({pairId: 1, npkOut: 1, relayer: address(0), fee: 0});
        vm.expectRevert(abi.encodeWithSelector(ICalyxShieldPool.PairNotListed.selector, 1));
        pool.placeOrder(p, a, memo, c0, c1);
        a.pairId = 0;
        a.npkOut = FIELD;
        vm.expectRevert(ICalyxShieldPool.BadField.selector);
        pool.placeOrder(p, a, memo, c0, c1);
        a.npkOut = 1;
        vm.expectRevert(ICalyxShieldPool.BadCiphertext.selector);
        pool.placeOrder(p, a, new bytes(10), c0, c1);
        a.relayer = relayer;
        a.fee = 10e6;
        vm.expectRevert(ICalyxShieldPool.AmountZero.selector);
        pool.placeOrder(p, a, memo, c0, c1);
        a.fee = 11e6;
        vm.expectRevert(ICalyxShieldPool.BadPublicAmount.selector);
        pool.placeOrder(p, a, memo, c0, c1);
        a.fee = 0;
        p.publicAsset = uint160(address(0xbeef));
        vm.expectRevert(ICalyxShieldPool.BadPublicAsset.selector);
        pool.placeOrder(p, a, memo, c0, c1);
    }

    function test_order_side_total_capped_below_2_96() public {
        vm.deal(alice, 2 ** 97);
        vm.prank(alice);
        pool.depositETH{value: 2 ** 95}(1, _ct());
        _order(address(weth), 2 ** 95, address(0), 0);
        bytes memory memo = _ct();
        bytes memory c0 = _ct();
        bytes memory c1 = _ct();
        SpendProof memory p = _proof(uint160(address(weth)), 2 ** 95);
        OrderArgs memory a = OrderArgs({pairId: 0, npkOut: 1, relayer: address(0), fee: 0});
        _allow(p, pool.extHashOrder(a, memo, c0, c1));
        vm.expectRevert(ICalyxShieldPool.AmountTooLarge.selector);
        pool.placeOrder(p, a, memo, c0, c1);
    }

    // ================================================================== settle (O-1..O-5, S-1, S-3, S-7, A-6..A-9)

    function test_settle_before_end_and_twice() public {
        _depositUsdg(alice, 100e6);
        _order(address(usdg), 10e6, address(0), 0);
        uint64 bid = pool.currentBatchId();
        vm.expectRevert(abi.encodeWithSelector(ICalyxShieldPool.BatchNotEnded.selector, 0, bid));
        pool.settle(0, bid);
        _toEnd();
        pool.settle(0, bid);
        vm.expectRevert(abi.encodeWithSelector(ICalyxShieldPool.BatchNotOpen.selector, 0, bid));
        pool.settle(0, bid);
        vm.expectRevert(abi.encodeWithSelector(ICalyxShieldPool.PairNotListed.selector, 5));
        pool.settle(5, bid);
    }

    function test_settle_empty_batch() public {
        uint64 bid = pool.currentBatchId();
        _toEnd();
        assertEq(uint8(pool.settle(0, bid)), uint8(BatchStatus.Settled));
    }

    function test_settle_exact_match_no_swap() public {
        _depositUsdg(alice, 10_000e6);
        _depositEth(bob, 10 ether);
        uint64 bid = pool.currentBatchId();
        uint256 buy = _order(address(usdg), 2000e6, address(0), 0); // wants Ethereum
        uint256 sell = _order(address(weth), 1 ether, address(0), 0); // wants USDG
        pm.setMode(2); // any swap attempt would fail the batch
        _toEnd();
        assertEq(uint8(pool.settle(0, bid)), uint8(BatchStatus.Settled));
        Batch memory b = pool.batch(0, bid);
        assertEq(b.totalOut[0], 2000e6 - 2000e6 * FEE / 10_000); // USDG to the seller
        assertEq(b.totalOut[1], 1 ether - 1 ether * FEE / 10_000); // Ethereum to the buyer
        assertEq(pool.feesOwed(address(usdg)), 2000e6 * FEE / 10_000);
        assertEq(pool.feesOwed(address(weth)), 1 ether * FEE / 10_000);
        pool.collectFees(address(usdg));
        pool.collectFees(address(weth));
        assertEq(usdg.balanceOf(treasury), 2000e6 * FEE / 10_000);
        assertEq(weth.balanceOf(treasury), 1 ether * FEE / 10_000);
        assertEq(pool.feesOwed(address(usdg)), 0);
        vm.expectRevert(ICalyxShieldPool.AmountZero.selector);
        pool.collectFees(address(usdg));
        (address t1, uint256 a1, address r1,) = pool.claimable(buy);
        assertEq(t1, address(weth));
        assertEq(a1, b.totalOut[1]);
        assertEq(r1, address(0));
        (address t2, uint256 a2,,) = pool.claimable(sell);
        assertEq(t2, address(usdg));
        assertEq(a2, b.totalOut[0]);
    }

    function test_settle_quote_remainder_swapped() public {
        _depositUsdg(alice, 10_000e6);
        _depositEth(bob, 10 ether);
        uint64 bid = pool.currentBatchId();
        _order(address(usdg), 3000e6, address(0), 0);
        _order(address(usdg), 1000e6, address(0), 0);
        _order(address(weth), 1 ether, address(0), 0);
        _toEnd();
        uint256 wethBefore = weth.balanceOf(address(pool));
        pool.settle(0, bid);
        Batch memory b = pool.batch(0, bid);
        assertEq(uint8(b.status), uint8(BatchStatus.Settled));
        // 2,000 USDG matched with 1 Ethereum; 2,000 USDG remainder swapped at 2,000 minus the 0.0625 % pool fee
        uint256 dexOut = 1 ether * (1_000_000 - 625) / 1_000_000;
        uint256 outBase = 1 ether + dexOut;
        assertEq(b.totalOut[1], outBase - outBase * FEE / 10_000);
        assertEq(b.totalOut[0], 2000e6 - 2000e6 * FEE / 10_000);
        assertEq(weth.balanceOf(address(pool)) - wethBefore, dexOut); // fees stay in the pool until collectFees
        assertEq(pool.feesOwed(address(weth)), outBase * FEE / 10_000);
        assertEq(weth.balanceOf(pool.executor()), 0);
        assertEq(usdg.balanceOf(pool.executor()), 0);
        assertEq(pool.executor().balance, 0);
    }

    function test_settle_base_remainder_swapped() public {
        _depositUsdg(alice, 10_000e6);
        _depositEth(bob, 10 ether);
        uint64 bid = pool.currentBatchId();
        _order(address(usdg), 1000e6, address(0), 0);
        _order(address(weth), 2 ether, address(0), 0);
        _toEnd();
        pool.settle(0, bid);
        Batch memory b = pool.batch(0, bid);
        // 1,000 USDG matched with 0.5 Ethereum; 1.5 Ethereum swapped
        uint256 dexOut = 3000e6 * (1_000_000 - 625) / 1_000_000;
        assertEq(b.totalOut[1], 0.5 ether - 0.5 ether * FEE / 10_000);
        uint256 outQuote = 1000e6 + dexOut;
        assertEq(b.totalOut[0], outQuote - outQuote * FEE / 10_000);
        assertEq(weth.balanceOf(pool.executor()) + usdg.balanceOf(pool.executor()) + pool.executor().balance, 0);
    }

    function test_settle_one_sided() public {
        _depositEth(bob, 10 ether);
        uint64 bid = pool.currentBatchId();
        uint256 id = _order(address(weth), 1 ether, address(0), 0);
        _toEnd();
        pool.settle(0, bid);
        (address t, uint256 a,,) = pool.claimable(id);
        assertEq(t, address(usdg));
        uint256 out = 2000e6 * (1_000_000 - 625) / 1_000_000;
        assertEq(a, out - out * FEE / 10_000);
    }

    function test_settle_dust_remainder_not_swapped() public {
        _depositEth(bob, 10 ether);
        uint64 bid = pool.currentBatchId();
        uint256 id = _order(address(weth), 1e8, address(0), 0); // worth 0.0002 USDG units < MIN_SWAP_OUT
        pm.setMode(2);
        _toEnd();
        assertEq(uint8(pool.settle(0, bid)), uint8(BatchStatus.Settled));
        (, uint256 a, address rt, uint256 ra) = pool.claimable(id);
        assertEq(a, 0);
        assertEq(rt, address(weth)); // SPEC 2.2.0: a dust remainder goes back to its side
        assertEq(ra, 1e8);
    }

    function _failCase() internal returns (uint64 bid, uint256 id) {
        _depositUsdg(alice, 10_000e6);
        bid = pool.currentBatchId();
        id = _order(address(usdg), 2000e6, address(0), 0);
        _toEnd();
    }

    function _assertFailed(uint64 bid, uint256 id, uint8 reason) internal {
        uint256 bal = usdg.balanceOf(address(pool));
        vm.expectEmit(true, true, false, false, address(pool));
        emit ICalyxShieldPool.BatchFailed(0, bid, reason, [uint128(0), uint128(0)]);
        assertEq(uint8(pool.settle(0, bid)), uint8(BatchStatus.Failed));
        assertEq(usdg.balanceOf(address(pool)), bal);
        _executorEmpty();
        (address ot, uint256 oa, address rt, uint256 ra) = pool.claimable(id);
        assertEq(ot, address(0));
        assertEq(oa, 0);
        assertEq(rt, address(usdg));
        assertEq(ra, 2000e6);
    }

    function _executorEmpty() internal view {
        assertEq(weth.balanceOf(pool.executor()) + usdg.balanceOf(pool.executor()) + pool.executor().balance, 0, "A-9");
    }

    /// SPEC 2.2.0 (owner, H-1): a swap that cannot clear the bound settles the batch with the remainder refunded to its
    /// side; the pool's balances are as before the attempt.
    function _assertZeroFill(uint64 bid, uint256 id) internal {
        uint256 bal = usdg.balanceOf(address(pool));
        uint256 wbal = weth.balanceOf(address(pool));
        assertEq(uint8(pool.settle(0, bid)), uint8(BatchStatus.Settled));
        assertEq(usdg.balanceOf(address(pool)), bal);
        assertEq(weth.balanceOf(address(pool)), wbal);
        _executorEmpty();
        Batch memory b = pool.batch(0, bid);
        assertEq(b.refundIn[1], 2000e6);
        assertEq(b.totalOut[1], 0);
        (address ot, uint256 oa, address rt, uint256 ra) = pool.claimable(id);
        assertEq(ot, address(weth));
        assertEq(oa, 0);
        assertEq(rt, address(usdg));
        assertEq(ra, 2000e6);
    }

    function test_dex_beyond_bound_refunds_remainder() public {
        (uint64 bid, uint256 id) = _failCase();
        pm.setPrice(2025e6, 1e18); // Ethereum 1.25 % dearer on the DEX than the oracle: beyond the 1 % bound
        _assertZeroFill(bid, id);
    }

    function test_dex_within_bound_fills() public {
        (uint64 bid, uint256 id) = _failCase();
        pm.setPrice(2010e6, 1e18); // Ethereum 0.5 % dearer: inside the bound
        assertEq(uint8(pool.settle(0, bid)), uint8(BatchStatus.Settled));
        Batch memory b = pool.batch(0, bid);
        assertEq(b.refundIn[1], 0);
        (, uint256 oa, address rt, uint256 ra) = pool.claimable(id);
        assertGe(oa, uint256(1 ether) * 9_890 / 10_000); // at least the oracle value minus 1 % and the 0.1 % fee
        assertEq(rt, address(0));
        assertEq(ra, 0);
    }

    function test_partial_fill_refunds_the_rest_pro_rata() public {
        _depositUsdg(alice, 10_000e6);
        uint64 bid = pool.currentBatchId();
        uint256 a = _order(address(usdg), 3000e6, address(0), 0);
        uint256 c = _order(address(usdg), 1000e6, address(0), 0);
        pm.setCapacity(1000e6); // the pool reaches its price limit after 1,000 USDG
        _toEnd();
        assertEq(uint8(pool.settle(0, bid)), uint8(BatchStatus.Settled));
        Batch memory b = pool.batch(0, bid);
        assertEq(b.refundIn[1], 3000e6);
        uint256 dexOut = uint256(1000e6) * 1e18 / 2000e6 * (1_000_000 - 625) / 1_000_000;
        assertEq(b.totalOut[1], dexOut - dexOut * FEE / 10_000);
        (, uint256 oa, address rt, uint256 ra) = pool.claimable(a);
        assertEq(rt, address(usdg));
        assertEq(ra, 2250e6); // 3/4 of the unfilled 3,000 USDG
        assertEq(oa, uint256(3000e6) * b.totalOut[1] / 4000e6);
        (,,, uint256 rc) = pool.claimable(c);
        assertEq(rc, 750e6);
        uint256[] memory ids = new uint256[](2);
        ids[0] = a;
        ids[1] = c;
        uint256 first = pool.nextLeafIndex();
        pool.claim(ids);
        uint256[] memory leaves = pool.getLeaves(first, 4);
        assertEq(leaves.length, 4); // two leaves per order: output, then refund
        assertEq(leaves[0], h3.hash3(pool.order(a).npkOut, uint160(address(weth)), oa));
        assertEq(leaves[1], h3.hash3(pool.order(a).npkOut, uint160(address(usdg)), 2250e6));
        _executorEmpty();
    }

    /// O-2: the price limit only bounds the marginal price; a pool that takes a large fee is caught by the minOut check
    /// on the filled part (here the pool keeps 2 % of the output while its price equals the oracle).
    function test_high_fee_pool_is_zero_fill() public {
        (uint64 bid, uint256 id) = _failCase();
        pm.setFeePips(20_000);
        _assertZeroFill(bid, id);
    }

    /// Partial fill with Ethereum in: the executor unwraps WETH, the pool fills part, the unused ETH is wrapped and
    /// returned, and the base side is refunded pro rata.
    function test_partial_fill_with_ethereum_in() public {
        _depositEth(bob, 10 ether);
        uint64 bid = pool.currentBatchId();
        uint256 id = _order(address(weth), 4 ether, address(0), 0);
        pm.setCapacity(1 ether);
        _toEnd();
        uint256 wBefore = weth.balanceOf(address(pool));
        assertEq(uint8(pool.settle(0, bid)), uint8(BatchStatus.Settled));
        Batch memory b = pool.batch(0, bid);
        assertEq(b.refundIn[0], 3 ether);
        assertEq(wBefore - weth.balanceOf(address(pool)), 1 ether, "only the filled Ethereum left the pool");
        (address ot, uint256 oa, address rt, uint256 ra) = pool.claimable(id);
        assertEq(ot, address(usdg));
        assertGt(oa, 0);
        assertEq(rt, address(weth));
        assertEq(ra, 3 ether);
        _executorEmpty();
    }

    function test_pool_revert_is_zero_fill() public {
        (uint64 bid, uint256 id) = _failCase();
        pm.setMode(2);
        _assertZeroFill(bid, id);
    }

    function test_zero_output_is_zero_fill() public {
        (uint64 bid, uint256 id) = _failCase();
        pm.setMode(3);
        _assertZeroFill(bid, id);
    }

    function test_half_fill_mode() public {
        (uint64 bid, uint256 id) = _failCase();
        pm.setMode(1);
        assertEq(uint8(pool.settle(0, bid)), uint8(BatchStatus.Settled));
        (, uint256 oa,, uint256 ra) = pool.claimable(id);
        assertEq(ra, 1000e6);
        assertGt(oa, 0);
        _executorEmpty();
    }

    function test_fail_on_stale_oracle() public {
        (uint64 bid, uint256 id) = _failCase();
        ethFeed.setUpdatedAt(block.timestamp - 93_601);
        _assertFailed(bid, id, 1);
    }

    function test_fail_on_bad_answers() public {
        (uint64 bid, uint256 id) = _failCase();
        usdgFeed.set(0);
        _assertFailed(bid, id, 1);
    }

    function test_fail_on_incomplete_round() public {
        (uint64 bid, uint256 id) = _failCase();
        ethFeed.setRounds(5, 4);
        _assertFailed(bid, id, 1);
    }

    function test_fail_on_broken_feed() public {
        (uint64 bid, uint256 id) = _failCase();
        ethFeed.setBroken(true);
        _assertFailed(bid, id, 1);
    }

    function test_fail_on_future_timestamp() public {
        (uint64 bid, uint256 id) = _failCase();
        ethFeed.setUpdatedAt(block.timestamp + 1);
        _assertFailed(bid, id, 1);
    }

    function test_settle_gas_guard() public {
        (uint64 bid,) = _failCase();
        vm.expectRevert(ICalyxShieldPool.SettleGasTooLow.selector);
        pool.settle{gas: 1_400_000}(0, bid);
        assertEq(uint8(pool.batch(0, bid).status), uint8(BatchStatus.Open));
        pool.settle{gas: 2_500_000}(0, bid);
        assertEq(uint8(pool.batch(0, bid).status), uint8(BatchStatus.Settled));
    }

    function test_only_self_executes_remainder() public {
        vm.expectRevert(ICalyxShieldPool.OnlySelf.selector);
        pool.executeRemainder(CalyxShieldPool.SwapReq(0, address(usdg), address(weth), 1, 1, 1, type(uint256).max));
    }

    function test_executor_access() public {
        CalyxShieldExecutor ex = CalyxShieldExecutor(payable(pool.executor()));
        vm.expectRevert(ICalyxShieldExecutor.OnlyPool.selector);
        ex.swapExactIn(_key(), address(usdg), address(weth), 1, 2 ** 96);
        vm.expectRevert(ICalyxShieldExecutor.OnlyPoolManager.selector);
        ex.unlockCallback("");
    }

    // ================================================================== claims (S-4, S-6, A-6, A-7)

    function test_claim_settled_inserts_npkOut_note() public {
        _depositUsdg(alice, 10_000e6);
        _depositEth(bob, 10 ether);
        uint64 bid = pool.currentBatchId();
        uint256 a = _order(address(usdg), 1234e6, address(0), 0);
        uint256 b = _order(address(usdg), 777e6, address(0), 0);
        uint256 c = _order(address(weth), 0.3 ether, address(0), 0);
        _toEnd();
        pool.settle(0, bid);
        Batch memory bt = pool.batch(0, bid);
        uint256[] memory ids = new uint256[](3);
        ids[0] = a;
        ids[1] = b;
        ids[2] = c;
        uint256 first = pool.nextLeafIndex();
        vm.prank(makeAddr("stranger"));
        pool.claim(ids);
        uint256[] memory leaves = pool.getLeaves(first, 3);
        uint256 outA = uint256(1234e6) * bt.totalOut[1] / bt.totalIn[1];
        uint256 outB = uint256(777e6) * bt.totalOut[1] / bt.totalIn[1];
        assertEq(leaves[0], h3.hash3(pool.order(a).npkOut, uint160(address(weth)), outA));
        assertEq(leaves[1], h3.hash3(pool.order(b).npkOut, uint160(address(weth)), outB));
        assertEq(leaves[2], h3.hash3(pool.order(c).npkOut, uint160(address(usdg)), bt.totalOut[0]));
        assertLe(outA + outB, bt.totalOut[1]);
        assertTrue(pool.order(a).claimed);

        vm.expectRevert(abi.encodeWithSelector(ICalyxShieldPool.AlreadyClaimed.selector, a));
        pool.claim(ids);
    }

    function test_claim_failed_refunds_in_full() public {
        (uint64 bid, uint256 id) = _failCase();
        ethFeed.setUpdatedAt(block.timestamp - 93_601); // stale at batch end: the batch fails
        pool.settle(0, bid);
        uint256[] memory ids = new uint256[](1);
        ids[0] = id;
        uint256 first = pool.nextLeafIndex();
        pool.claim(ids);
        assertEq(pool.getLeaves(first, 1)[0], h3.hash3(pool.order(id).npkOut, uint160(address(usdg)), 2000e6));
    }

    function test_claim_checks() public {
        uint256[] memory ids = new uint256[](1);
        ids[0] = 0;
        vm.expectRevert(abi.encodeWithSelector(ICalyxShieldPool.UnknownOrder.selector, 0));
        pool.claim(ids);
        _depositUsdg(alice, 100e6);
        uint256 id = _order(address(usdg), 1e6, address(0), 0);
        ids[0] = id;
        vm.expectRevert(abi.encodeWithSelector(ICalyxShieldPool.BatchNotFinal.selector, 0, pool.order(id).batchId));
        pool.claim(ids);
    }

    function test_settle_and_claim_while_paused() public {
        (uint64 bid, uint256 id) = _failCase();
        vm.prank(guardian);
        pool.pause();
        pool.settle(0, bid);
        uint256[] memory ids = new uint256[](1);
        ids[0] = id;
        pool.claim(ids);
    }

    /// @dev Sums what the orders' claims pay per asset, and checks A-6 per direction for a settled batch.
    function _claimSums(uint64 bid, uint256[] memory ids, bool settled) internal view returns (uint256 paidU, uint256 paidW) {
        uint256[2] memory outSum;
        uint256[2] memory refSum;
        for (uint256 i; i < ids.length; ++i) {
            uint8 dir = pool.order(ids[i]).dir;
            (address ot, uint256 oa, address rt, uint256 ra) = pool.claimable(ids[i]);
            if (ot == address(usdg)) paidU += oa;
            if (ot == address(weth)) paidW += oa;
            if (rt == address(usdg)) paidU += ra;
            if (rt == address(weth)) paidW += ra;
            outSum[dir] += oa;
            refSum[dir] += ra;
        }
        if (settled) {
            Batch memory bt = pool.batch(0, bid);
            for (uint256 d; d < 2; ++d) {
                assertLe(outSum[d], bt.totalOut[d], "A-6 out");
                assertLe(refSum[d], bt.refundIn[d], "A-6 refund");
            }
        }
    }

    function testFuzz_batch_conservation(uint96 q1, uint96 q2, uint96 b1, uint96 b2, uint32 priceBps) public {
        q1 = uint96(bound(q1, 0, 5_000_000e6));
        q2 = uint96(bound(q2, 0, 5_000_000e6));
        b1 = uint96(bound(b1, 0, 2_000 ether));
        b2 = uint96(bound(b2, 0, 2_000 ether));
        priceBps = uint32(bound(priceBps, 9_800, 10_200)); // DEX up to 2 % off the oracle: fills, partial fills, zero fills
        pm.setPrice(uint256(2000e6) * priceBps / 10_000, 1e18);
        usdg.mint(alice, 20_000_000e6);
        _depositUsdg(alice, 10_000_000e6);
        vm.deal(bob, 10_000 ether);
        _depositEth(bob, 4_000 ether);
        uint64 bid = pool.currentBatchId();
        uint256[] memory ids = new uint256[](4);
        uint256 n;
        if (q1 != 0) ids[n++] = _order(address(usdg), q1, address(0), 0);
        if (q2 != 0) ids[n++] = _order(address(usdg), q2, address(0), 0);
        if (b1 != 0) ids[n++] = _order(address(weth), b1, address(0), 0);
        if (b2 != 0) ids[n++] = _order(address(weth), b2, address(0), 0);
        assembly ("memory-safe") {
            mstore(ids, n)
        }
        uint256 uBefore = usdg.balanceOf(address(pool));
        uint256 wBefore = weth.balanceOf(address(pool));
        _toEnd();
        BatchStatus s = pool.settle(0, bid);
        (uint256 paidU, uint256 paidW) = _claimSums(bid, ids, s == BatchStatus.Settled);
        uint256 escU = uint256(q1) + q2;
        uint256 escW = uint256(b1) + b2;
        // The pool must still hold every unit owed by this batch on top of the deposits that did not order.
        assertGe(usdg.balanceOf(address(pool)), uBefore - escU + paidU, "usdg owed");
        assertGe(weth.balanceOf(address(pool)), wBefore - escW + paidW, "weth owed");
        if (s == BatchStatus.Settled) {
            Batch memory bt = pool.batch(0, bid);
            assertTrue(bt.refundIn[0] == 0 || bt.refundIn[1] == 0, "only the excess side is refunded");
        } else {
            assertEq(paidU, escU);
            assertEq(paidW, escW);
        }
    }


    // ================================================================== pinned formats (02-formats.md s6)

    function test_extHash_formats_pinned() public {
        bytes memory c0 = _ct();
        bytes memory c1 = _ct();
        bytes memory memo = _ct();
        bytes32 dom = keccak256("calyx-shield-pool/ext");
        assertEq(
            pool.extHashTransfer(relayer, 7, c0, c1),
            uint256(keccak256(abi.encode(dom, block.chainid, address(pool), uint8(1), relayer, uint256(7), keccak256(c0), keccak256(c1)))) >> 3
        );
        WithdrawArgs memory w = WithdrawArgs({recipient: bob, unwrap: true, amount: 5, relayer: relayer, fee: 7});
        assertEq(
            pool.extHashWithdraw(w, c0, c1),
            uint256(
                keccak256(
                    abi.encode(dom, block.chainid, address(pool), uint8(2), bob, true, uint256(5), relayer, uint256(7), keccak256(c0), keccak256(c1))
                )
            ) >> 3
        );
        OrderArgs memory o = OrderArgs({pairId: 0, npkOut: 99, relayer: relayer, fee: 7});
        assertEq(
            pool.extHashOrder(o, memo, c0, c1),
            uint256(
                keccak256(
                    abi.encode(
                        dom, block.chainid, address(pool), uint8(3), uint256(0), uint256(99), keccak256(memo), relayer, uint256(7), keccak256(c0), keccak256(c1)
                    )
                )
            ) >> 3
        );
    }

    // ================================================================== exact netting rounding (O-3)

    function _px() internal pure returns (uint256 num, uint256 den) {
        num = uint256(210_033_000_000) * 1e14; // 2,100.33 USD per Ethereum, USDG 6 dec + feed 8 dec
        den = uint256(1e8) * 1e26; // 1 USD per USDG, WETH 18 dec + feed 8 dec
    }

    function test_netting_rounds_down_quote_heavy() public {
        ethFeed.set(210_033_000_000);
        pm.setPrice(2100.33e6, 1e18);
        _depositUsdg(alice, 100_000e6);
        _depositEth(bob, 10 ether);
        uint64 bid = pool.currentBatchId();
        uint256 b = 123_456_789_012_345_678; // floor and ceil differ even after the fee
        _order(address(weth), b, address(0), 0);
        _order(address(usdg), 5_000e6, address(0), 0);
        _toEnd();
        pool.settle(0, bid);
        (uint256 num, uint256 den) = _px();
        uint256 valueB = b * num / den; // floor
        assertTrue((b * num) % den != 0, "case must round");
        assertEq(pool.batch(0, bid).totalOut[0], valueB - valueB * FEE / 10_000);
    }

    function test_netting_rounds_down_base_heavy() public {
        ethFeed.set(210_033_000_000);
        pm.setPrice(2100.33e6, 1e18);
        _depositUsdg(alice, 100_000e6);
        _depositEth(bob, 10 ether);
        uint64 bid = pool.currentBatchId();
        uint256 a = 1_234_567_891;
        _order(address(usdg), a, address(0), 0);
        _order(address(weth), 3 ether, address(0), 0);
        _toEnd();
        pool.settle(0, bid);
        (uint256 num, uint256 den) = _px();
        uint256 matched = a * den / num; // floor
        assertTrue((a * den) % num != 0, "case must round");
        assertEq(pool.batch(0, bid).totalOut[1], matched - matched * FEE / 10_000);
    }


    // ================================================================== review fixes (M-1, L-1, L-2, L-4, executor receive)

    /// M-1: the price is the round in force at batch end; a later oracle move does not change it.
    function test_price_is_the_round_at_batch_end() public {
        _depositUsdg(alice, 100_000e6);
        _depositEth(bob, 10 ether);
        uint64 bid = pool.currentBatchId();
        _order(address(weth), 1 ether, address(0), 0);
        _order(address(usdg), 5_000e6, address(0), 0);
        _toEnd();
        vm.warp(block.timestamp + 300);
        ethFeed.set(2600e8); // 30 % up after the end: must be ignored
        pool.settle(0, bid);
        assertEq(pool.batch(0, bid).totalOut[0], 2000e6 - 2000e6 * FEE / 10_000);
    }

    function test_price_round_lookup_limits() public {
        _depositEth(bob, 10 ether);
        uint64 bid = pool.currentBatchId();
        uint256 id = _order(address(weth), 1 ether, address(0), 0);
        _toEnd();
        vm.warp(block.timestamp + 1);
        for (uint256 i; i < 33; ++i) ethFeed.set(2000e8); // 33 newer rounds: the end round is 33 steps back, one too many
        assertEq(uint8(pool.settle(0, bid)), uint8(BatchStatus.Failed));
        (address ot,,, uint256 ra) = pool.claimable(id);
        assertEq(ot, address(0));
        assertEq(ra, 1 ether);
    }

    function test_price_round_within_steps() public {
        _depositEth(bob, 10 ether);
        uint64 bid = pool.currentBatchId();
        _order(address(weth), 1 ether, address(0), 0);
        _toEnd();
        vm.warp(block.timestamp + 1);
        for (uint256 i; i < 32; ++i) ethFeed.set(9999e8); // exactly MAX_ROUND_STEPS back
        assertEq(uint8(pool.settle(0, bid)), uint8(BatchStatus.Settled));
    }

    /// L-2: an output of 2^96 or more fails the batch instead of minting an unspendable note.
    function test_output_cap_never_mints_2_96() public {
        _depositUsdg(alice, 100_000e6);
        uint64 bid = pool.currentBatchId();
        uint256 id = _order(address(usdg), 2000e6, address(0), 0);
        pm.setPrice(1, 1e20); // the pool pays absurdly many wei per USDG unit
        vm.deal(address(pm), 1e31);
        _toEnd();
        uint256 bal = usdg.balanceOf(address(pool));
        // SPEC 2.2.0: the swap's own cap check makes it a zero fill; the whole remainder goes back
        assertEq(uint8(pool.settle(0, bid)), uint8(BatchStatus.Settled));
        assertEq(usdg.balanceOf(address(pool)), bal);
        (, uint256 oa, address rt, uint256 ra) = pool.claimable(id);
        assertEq(oa, 0);
        assertEq(rt, address(usdg));
        assertEq(ra, 2000e6);
    }

    /// L-4: hooked or dynamic-fee pool keys cannot be listed.
    function test_listPair_refuses_hooks_and_dynamic_fee() public {
        MockToken t = new MockToken("T", 18);
        vm.startPrank(admin);
        pool.listAsset(address(t), address(usdgFeed));
        (address c0, address c1) = uint160(address(t)) < uint160(address(usdg)) ? (address(t), address(usdg)) : (address(usdg), address(t));
        V4PoolKey memory k = V4PoolKey({currency0: c0, currency1: c1, fee: 3000, tickSpacing: 60, hooks: address(0x4444)});
        vm.expectRevert(ICalyxShieldPool.BadParams.selector);
        pool.listPair(address(t), address(usdg), k, 100, 3600);
        k.hooks = address(0);
        k.fee = 0x800000;
        vm.expectRevert(ICalyxShieldPool.BadParams.selector);
        pool.listPair(address(t), address(usdg), k, 100, 3600);
        k.fee = 3000;
        pool.listPair(address(t), address(usdg), k, 100, 3600);
        vm.stopPrank();
    }

    function test_executor_refuses_stray_eth() public {
        vm.prank(alice);
        (bool ok,) = pool.executor().call{value: 1}("");
        assertFalse(ok);
    }

    // ================================================================== admin (X-2..X-4)

    function test_admin_powers() public {
        vm.expectRevert(CalyxShieldPool.NotAdmin.selector);
        pool.listAsset(address(1), address(2));
        vm.expectRevert(CalyxShieldPool.NotGuardian.selector);
        pool.pause();
        vm.prank(guardian);
        pool.pause();
        vm.prank(guardian);
        vm.expectRevert(CalyxShieldPool.NotAdmin.selector);
        pool.unpause();
        vm.prank(admin);
        pool.unpause();
        assertFalse(pool.paused());

        vm.startPrank(admin);
        vm.expectRevert(ICalyxShieldPool.AlreadyListed.selector);
        pool.listAsset(address(usdg), address(usdgFeed));
        vm.expectRevert(ICalyxShieldPool.AlreadyListed.selector);
        pool.listPair(address(usdg), address(weth), _key(), 100, 93_600);
        vm.expectRevert(ICalyxShieldPool.BadParams.selector);
        pool.listPair(address(weth), address(usdg), _key(), 29, 93_600);
        vm.expectRevert(ICalyxShieldPool.BadParams.selector);
        pool.listPair(address(weth), address(usdg), _key(), 301, 93_600);
        vm.expectRevert(ICalyxShieldPool.BadParams.selector);
        pool.listPair(address(weth), address(usdg), _key(), 100, 2 days + 1);
        V4PoolKey memory bad = _key();
        bad.currency1 = address(0xbeef);
        MockToken t = new MockToken("T", 18);
        pool.listAsset(address(t), address(usdgFeed));
        vm.expectRevert(ICalyxShieldPool.BadParams.selector);
        pool.listPair(address(t), address(usdg), bad, 100, 3600);
        pool.setGuardian(bob);
        pool.setAdmin(alice);
        vm.stopPrank();
        assertEq(pool.guardian(), bob);
        assertEq(pool.admin(), alice);
    }
}

// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {Vm} from "forge-std/Vm.sol";
import {PBBase} from "./PBBase.sol";
import {PrivacyVault} from "../../src/privacy-baskets/PrivacyVault.sol";
import {PrivacyBasket} from "../../src/privacy-baskets/PrivacyBasket.sol";
import {CalyxFeeSink} from "../../src/privacy-baskets/CalyxFeeSink.sol";
import {Route} from "../../src/privacy-baskets/interfaces/IPrivacyBaskets.sol";
import {PBToken, PBFeeToken, PBPausableToken, PBAggregator, lifiData} from "./PBMocks.sol";

/// @notice Unit and fuzz tests of docs/privacy-baskets/01-invariants.md. Proofs are mocked here (the verifier returns
///         true); RealProof.t.sol runs production PLONK proofs, the circuit tests check the constraints.
contract PrivacyVaultTest is PBBase {
    // ================================================================== deposit (A-4, N-8)

    function test_A4_deposit_insertsOneLeafAndExactBalance() public {
        uint256 before = usdg.balanceOf(address(vault));
        uint256 leaf = _deposit(alice, 123e6);
        assertEq(leaf, 0);
        assertEq(vault.nextLeafIndex(), 1);
        assertEq(usdg.balanceOf(address(vault)) - before, 123e6);
    }

    function testFuzz_A4_deposit(uint96 amount) public {
        vm.assume(amount > 0);
        _deposit(alice, amount);
        assertEq(usdg.balanceOf(address(vault)), amount);
    }

    function test_N8_depositLeafIsComputedByVault() public {
        usdg.mint(alice, 10e6);
        vm.startPrank(alice);
        usdg.approve(address(vault), 10e6);
        vm.recordLogs();
        vault.deposit(777, 10e6, ct());
        vm.stopPrank();
        Vm.Log[] memory logs = vm.getRecordedLogs();
        uint256 expected = h3.hash3(777, uint160(USDG_ADDR), 10e6);
        bool found;
        for (uint256 i; i < logs.length; ++i) {
            if (logs[i].topics[0] == PrivacyVault.NoteCommitted.selector) {
                (uint256 c,) = abi.decode(logs[i].data, (uint256, bytes));
                assertEq(c, expected);
                found = true;
            }
        }
        assertTrue(found);
    }

    function test_deposit_rejects() public {
        usdg.mint(alice, 10e6);
        vm.startPrank(alice);
        usdg.approve(address(vault), 10e6);
        vm.expectRevert(PrivacyVault.BadAmount.selector);
        vault.deposit(1, 0, ct());
        vm.expectRevert(PrivacyVault.BadField.selector);
        vault.deposit(FIELD, 1, ct());
        vm.expectRevert(PrivacyVault.BadCiphertext.selector);
        vault.deposit(1, 1, new bytes(113));
        vm.expectRevert(PrivacyVault.BadAmount.selector);
        vault.deposit(1, 1 << 96, ct());
        vm.stopPrank();
    }

    // ================================================================== proofs (N-1..N-3, N-9, B-4, B-5, A-5, A-6)

    function test_N1_nullifierOnce() public {
        _deposit(alice, 100e6);
        PrivacyVault.SpendProof memory p = _proof(uint160(USDG_ADDR), BUY_LOT, 0);
        vault.placeOrder(p, PrivacyVault.OrderArgs(0, 1, address(0)), ct(), ct(), ct());
        p.root = vault.lastRoot();
        vm.expectRevert(abi.encodeWithSelector(PrivacyVault.NullifierAlreadySpent.selector, p.nullifiers[0]));
        vault.placeOrder(p, PrivacyVault.OrderArgs(0, 1, address(0)), ct(), ct(), ct());
        // across operations too
        PrivacyVault.SpendProof memory w = _proof(uint160(USDG_ADDR), 1e6, 0);
        w.nullifiers[1] = p.nullifiers[1];
        vm.expectRevert(abi.encodeWithSelector(PrivacyVault.NullifierAlreadySpent.selector, p.nullifiers[1]));
        vault.withdraw(w, PrivacyVault.WithdrawArgs(alice, false, 0, 1e6, address(0)), "", ct(), ct());
    }

    function test_N2_distinctNullifiers() public {
        _deposit(alice, 100e6);
        PrivacyVault.SpendProof memory p = _proof(uint160(USDG_ADDR), BUY_LOT, 0);
        p.nullifiers[1] = p.nullifiers[0];
        vm.expectRevert(PrivacyVault.DuplicateNullifier.selector);
        vault.placeOrder(p, PrivacyVault.OrderArgs(0, 1, address(0)), ct(), ct(), ct());
    }

    function test_N3_rootHistory() public {
        _deposit(alice, 100e6);
        uint256 old = vault.lastRoot();
        PrivacyVault.SpendProof memory p = _proof(uint160(USDG_ADDR), 1e6, 0);
        p.root = 0;
        vm.expectRevert(PrivacyVault.UnknownRoot.selector);
        vault.withdraw(p, PrivacyVault.WithdrawArgs(alice, false, 0, 1e6, address(0)), "", ct(), ct());
        p.root = 12345;
        vm.expectRevert(PrivacyVault.UnknownRoot.selector);
        vault.withdraw(p, PrivacyVault.WithdrawArgs(alice, false, 0, 1e6, address(0)), "", ct(), ct());
        for (uint256 i; i < 250; ++i) _deposit(alice, 1); // 250 more roots
        assertTrue(vault.isKnownRoot(old));
    }

    function testFuzz_N9_fieldChecks(uint256 x, uint8 which) public {
        x = bound(x, FIELD, type(uint256).max);
        _deposit(alice, 100e6);
        PrivacyVault.SpendProof memory p = _proof(uint160(USDG_ADDR), 1e6, 0);
        which = which % 5;
        if (which == 0) p.nullifiers[0] = x;
        else if (which == 1) p.nullifiers[1] = x;
        else if (which == 2) p.commitments[0] = x;
        else if (which == 3) p.commitments[1] = x;
        else p.root = x;
        vm.expectRevert(PrivacyVault.BadField.selector);
        vault.withdraw(p, PrivacyVault.WithdrawArgs(alice, false, 0, 1e6, address(0)), "", ct(), ct());
    }

    function test_invalidProofReverts() public {
        _deposit(alice, 100e6);
        mockVerifier.set(false);
        PrivacyVault.SpendProof memory p = _proof(uint160(USDG_ADDR), 1e6, 0);
        vm.expectRevert(PrivacyVault.InvalidProof.selector);
        vault.withdraw(p, PrivacyVault.WithdrawArgs(alice, false, 0, 1e6, address(0)), "", ct(), ct());
    }

    function test_B4_zeroRelayerWithFee() public {
        _deposit(alice, 100e6);
        PrivacyVault.SpendProof memory p = _proof(uint160(USDG_ADDR), 1e6, 1);
        vm.expectRevert(PrivacyVault.BadRelayer.selector);
        vault.withdraw(p, PrivacyVault.WithdrawArgs(alice, false, 0, 1e6, address(0)), "", ct(), ct());
    }

    function test_B5_A6_withdrawPaysBoundRelayerWhoeverSubmits() public {
        _deposit(alice, 100e6);
        PrivacyVault.SpendProof memory p = _proof(uint160(USDG_ADDR), 30e6, 0.2e6);
        address recipient = makeAddr("fresh");
        uint256 vb = usdg.balanceOf(address(vault));
        vm.prank(makeAddr("someoneElse"));
        vault.withdraw(p, PrivacyVault.WithdrawArgs(recipient, false, 0, 30e6, relayer), "", ct(), ct());
        assertEq(usdg.balanceOf(recipient), 30e6);
        assertEq(usdg.balanceOf(relayer), 0.2e6);
        assertEq(vb - usdg.balanceOf(address(vault)), 30.2e6);
    }

    function test_withdraw_toEth() public {
        _deposit(alice, 100e6);
        vm.deal(address(lifi), 1 ether);
        address recipient = makeAddr("fresh");
        PrivacyVault.SpendProof memory p = _proof(uint160(USDG_ADDR), 10e6, 0);
        bytes memory route = lifiData(address(usdg), 10e6, address(0), 0.004 ether, recipient);
        vault.withdraw(p, PrivacyVault.WithdrawArgs(recipient, true, 0.004 ether, 10e6, address(0)), route, ct(), ct());
        assertEq(recipient.balance, 0.004 ether);
        // minEthOut not met
        PrivacyVault.SpendProof memory q = _proof(uint160(USDG_ADDR), 10e6, 0);
        bytes memory bad = lifiData(address(usdg), 10e6, address(0), 0.001 ether, recipient);
        vm.expectRevert(abi.encodeWithSelector(PrivacyVault.EthTooLow.selector, 0.001 ether, 0.004 ether));
        vault.withdraw(q, PrivacyVault.WithdrawArgs(recipient, true, 0.004 ether, 10e6, address(0)), bad, ct(), ct());
    }

    function test_withdraw_toEth_cannotOverspend() public {
        _deposit(alice, 100e6);
        vm.deal(address(lifi), 1 ether);
        address recipient = makeAddr("fresh");
        PrivacyVault.SpendProof memory p = _proof(uint160(USDG_ADDR), 10e6, 0);
        bytes memory route = lifiData(address(usdg), 11e6, address(0), 0.004 ether, recipient);
        vm.expectRevert(); // allowance is exactly 10e6
        vault.withdraw(p, PrivacyVault.WithdrawArgs(recipient, true, 0, 10e6, address(0)), route, ct(), ct());
    }

    function test_withdraw_rejects() public {
        _deposit(alice, 100e6);
        PrivacyVault.SpendProof memory p = _proof(uint160(USDG_ADDR), 1e6, 0);
        vm.expectRevert(PrivacyVault.BadAmount.selector);
        vault.withdraw(p, PrivacyVault.WithdrawArgs(alice, false, 0, 2e6, address(0)), "", ct(), ct());
        p.publicAsset = uint160(address(basket));
        vm.expectRevert(PrivacyVault.BadAsset.selector);
        vault.withdraw(p, PrivacyVault.WithdrawArgs(alice, false, 0, 1e6, address(0)), "", ct(), ct());
    }

    function test_merge() public {
        _deposit(alice, 100e6);
        PrivacyVault.SpendProof memory p = _proof(uint160(USDG_ADDR), 0, 0.01e6);
        uint256 leaves = vault.nextLeafIndex();
        vault.merge(p, relayer, ct(), ct());
        assertEq(vault.nextLeafIndex(), leaves + 2);
        assertEq(usdg.balanceOf(relayer), 0.01e6);
        PrivacyVault.SpendProof memory q = _proof(uint160(USDG_ADDR), 1, 0);
        vm.expectRevert(PrivacyVault.BadAmount.selector);
        vault.merge(q, address(0), ct(), ct());
        PrivacyVault.SpendProof memory r = _proof(uint160(address(0xBEEF)), 0, 0);
        vm.expectRevert(PrivacyVault.BadAsset.selector);
        vault.merge(r, address(0), ct(), ct());
        PrivacyVault.SpendProof memory u = _proof(uint160(address(basket)), 0, 0);
        vault.merge(u, address(0), ct(), ct());
    }

    // ================================================================== orders

    function test_order_lotsAreFixed() public {
        _deposit(alice, 100e6);
        PrivacyVault.SpendProof memory p = _proof(uint160(USDG_ADDR), BUY_LOT + 1, 0);
        vm.expectRevert(PrivacyVault.BadAmount.selector);
        vault.placeOrder(p, PrivacyVault.OrderArgs(0, 1, address(0)), ct(), ct(), ct());
        PrivacyVault.SpendProof memory q = _proof(uint160(address(basket)), SELL_LOT - 1, 0);
        vm.expectRevert(PrivacyVault.BadAmount.selector);
        vault.placeOrder(q, PrivacyVault.OrderArgs(0, 1, address(0)), ct(), ct(), ct());
        PrivacyVault.SpendProof memory r = _proof(uint160(address(tokA)), BUY_LOT, 0);
        vm.expectRevert(PrivacyVault.BadAsset.selector);
        vault.placeOrder(r, PrivacyVault.OrderArgs(0, 1, address(0)), ct(), ct(), ct());
        vm.expectRevert(PrivacyVault.UnknownBasket.selector);
        vault.placeOrder(p, PrivacyVault.OrderArgs(7, 1, address(0)), ct(), ct(), ct());
    }

    function test_order_unitsOfAnotherBasketRejected() public {
        PrivacyBasket other = _createBasket("Other", "QOTH", 100);
        PrivacyVault.SpendProof memory q = _proof(uint160(address(other)), SELL_LOT, 0);
        vm.expectRevert(PrivacyVault.BadAsset.selector);
        vault.placeOrder(q, PrivacyVault.OrderArgs(0, 1, address(0)), ct(), ct(), ct());
    }

    // ================================================================== batches (S-1..S-9, A-7..A-9, O-*)

    function _fiveBuys() internal {
        _deposit(alice, 1000e6);
        for (uint256 i; i < 5; ++i) _buy(0, 0.1e6);
    }

    function test_S2_notReadyBeforeWindowOrMinOrders() public {
        _deposit(alice, 1000e6);
        for (uint256 i; i < 4; ++i) _buy(0, 0);
        _skip(WINDOW);
        vm.expectRevert(PrivacyVault.NotReady.selector);
        _settle(0, new Route[](0));
        _buy(0, 0);
        assertTrue(vault.isReady(0));
        // a fresh batch is not ready before its window
        _settle(0, _buyRoutes(basket, 5 * (BUY_LOT - 25e3), 10_000));
        for (uint256 i; i < 5; ++i) _buy(0, 0);
        vm.expectRevert(PrivacyVault.NotReady.selector);
        _settle(0, new Route[](0));
    }

    function test_settle_buyOnly_A7_S7_A9() public {
        _fiveBuys();
        _skip(WINDOW);
        uint256 net = 5 * (BUY_LOT - BUY_LOT * FEE_BPS / 10_000);
        _settle(0, _buyRoutes(basket, net, 10_000));
        PrivacyVault.Batch memory b = vault.batch(0, 0);
        assertEq(uint8(b.status), uint8(PrivacyVault.Status.Settled));
        assertEq(b.price, 100e6);
        // net 124.875 USDG at $100 per unit -> 1.24875 units -> 0.24975 per order
        assertEq(b.unitsPerBuy, 0.24975e18);
        assertEq(vault.feesOwed(), 5 * 25e3);
        assertEq(basket.totalUnits(), 1.24875e18);
        assertEq(vault.owedUnits(0), 5 * uint256(b.unitsPerBuy));
        assertEq(vault.openBuyEscrow(), 0);
        assertEq(vault.currentBatch(0), 1);
        // A-2
        uint256[] memory req = basket.required(basket.totalUnits());
        assertGe(tokA.balanceOf(address(basket)), req[0]);
        assertGe(tokB.balanceOf(address(basket)), req[1]);
        // A-11
        assertEq(usdg.balanceOf(address(basket)), 0);
        assertEq(tokA.balanceOf(address(vault)), 0);
        // claim: S-6
        uint256 leaves = vault.nextLeafIndex();
        vault.claim(_ids(0, 5));
        assertEq(vault.nextLeafIndex(), leaves + 5);
        assertEq(vault.owedUnits(0), 0);
        vm.expectRevert(abi.encodeWithSelector(PrivacyVault.AlreadyClaimed.selector, 2));
        vault.claim(_ids(2, 1));
    }

    function test_S6_claimLeafUsesNpkOut() public {
        _deposit(alice, 1000e6);
        PrivacyVault.SpendProof memory p = _proof(uint160(USDG_ADDR), BUY_LOT, 0);
        vault.placeOrder(p, PrivacyVault.OrderArgs(0, 4242, address(0)), ct(), ct(), ct());
        for (uint256 i; i < 4; ++i) _buy(0, 0);
        _skip(WINDOW);
        _settle(0, _buyRoutes(basket, 5 * (BUY_LOT - 25e3), 10_000));
        uint256 per = vault.batch(0, 0).unitsPerBuy;
        vm.recordLogs();
        vm.prank(makeAddr("stranger"));
        vault.claim(_ids(0, 1));
        Vm.Log[] memory logs = vm.getRecordedLogs();
        uint256 expected = h3.hash3(4242, uint160(address(basket)), per);
        for (uint256 i; i < logs.length; ++i) {
            if (logs[i].topics[0] == PrivacyVault.OrderClaimed.selector) {
                (, uint256 c,,) = abi.decode(logs[i].data, (uint256, uint256, uint256, uint256));
                assertEq(c, expected);
            }
        }
    }

    function _unitsFromBuys(uint256 n) internal {
        _deposit(alice, n * BUY_LOT + 100e6);
        for (uint256 i; i < n; ++i) _buy(0, 0);
        _skip(WINDOW);
        _settle(0, _buyRoutes(basket, n * (BUY_LOT - 25e3), 10_000));
    }

    function test_settle_sellOnly_O3() public {
        _unitsFromBuys(10); // 2.4975 units outstanding
        uint256 b0 = vault.currentBatch(0);
        for (uint256 i; i < 5; ++i) _sell(0, 0);
        _skip(WINDOW);
        uint256 units = 5 * SELL_LOT;
        _settle(0, _sellRoutes(basket, units, 10_000));
        PrivacyVault.Batch memory b = vault.batch(0, b0);
        assertEq(uint8(b.status), uint8(PrivacyVault.Status.Settled));
        // 1.25 units * $100 = 125 USDG gross, fee 0.125, per order 24.975
        assertEq(b.usdgPerSell, 24.975e6);
        assertEq(basket.totalUnits(), 2.4975e18 - 1.25e18);
        uint256[] memory req = basket.required(basket.totalUnits());
        assertGe(tokA.balanceOf(address(basket)), req[0]);
        assertGe(tokB.balanceOf(address(basket)), req[1]);
    }

    function test_settle_netting_O4_buyHeavy() public {
        _unitsFromBuys(10);
        uint256 b0 = vault.currentBatch(0);
        for (uint256 i; i < 2; ++i) _sell(0, 0); // 0.5 units = 50 USDG
        for (uint256 i; i < 4; ++i) _buy(0, 0); // 99.9 net
        _skip(WINDOW);
        uint256 total = basket.totalUnits();
        uint256 R = 4 * (BUY_LOT - 25e3) - 50e6;
        _settle(0, _buyRoutes(basket, R, 10_000));
        PrivacyVault.Batch memory b = vault.batch(0, b0);
        // sellers get exactly the oracle value of their units, minus the fee
        assertEq(b.usdgPerSell, (50e6 - 50e6 * FEE_BPS / 10_000) / 2);
        // buyers get the sellers' 0.5 units plus the new units: (0.5 + 0.499) / 4
        assertEq(b.unitsPerBuy, (0.5e18 + 0.499e18) / 4);
        assertEq(basket.totalUnits(), total + 0.499e18);
    }

    function test_settle_netting_sellHeavy() public {
        _unitsFromBuys(20);
        uint256 b0 = vault.currentBatch(0);
        for (uint256 i; i < 4; ++i) _sell(0, 0); // 1 unit = 100 USDG
        _buy(0, 0); // 24.975 net -> 0.24975 units matched
        _skip(WINDOW);
        uint256 E = 1e18 - 0.24975e18;
        _settle(0, _sellRoutes(basket, E, 10_000));
        PrivacyVault.Batch memory b = vault.batch(0, b0);
        assertEq(b.unitsPerBuy, 0.24975e18);
        uint256 gross = 24.975e6 + 75.025e6;
        assertEq(b.usdgPerSell, (gross - gross * FEE_BPS / 10_000) / 4);
    }

    function test_S8_O2_badRouteFailsWholeBatch() public {
        _fiveBuys();
        _skip(WINDOW);
        uint256 vb = usdg.balanceOf(address(vault));
        uint256 net = 5 * (BUY_LOT - 25e3);
        vm.expectRevert(); // a route that misses the bound reverts; the batch stays open (review H-1)
        _settle(0, _buyRoutes(basket, net, 9_899)); // just past 1% slippage
        PrivacyVault.Batch memory b = vault.batch(0, 0);
        assertEq(uint8(b.status), uint8(PrivacyVault.Status.Open));
        assertEq(usdg.balanceOf(address(vault)), vb);
        assertEq(basket.totalUnits(), 0);
        assertEq(vault.feesOwed(), 0);
        assertEq(vault.owedUsdg(), 0);
        // a good route still settles it later; if none ever fits, expire refunds every lot after maxWait (A-8)
        _skip(MAX_WAIT);
        vault.expire(0);
        assertEq(vault.owedUsdg(), 5 * BUY_LOT);
        uint256 leaves = vault.nextLeafIndex();
        vault.claim(_ids(0, 5));
        assertEq(vault.nextLeafIndex(), leaves + 5);
        assertEq(vault.owedUsdg(), 0);
        assertEq(vault.currentBatch(0), 1);
    }

    function test_O2_withinBoundSettles() public {
        _fiveBuys();
        _skip(WINDOW);
        _settle(0, _buyRoutes(basket, 5 * (BUY_LOT - 25e3), 9_901));
        assertEq(uint8(_status(0, 0)), uint8(PrivacyVault.Status.Settled));
    }

    function test_O3_sellBelowBoundFails() public {
        _unitsFromBuys(10);
        uint256 b0 = vault.currentBatch(0);
        for (uint256 i; i < 5; ++i) _sell(0, 0);
        _skip(WINDOW);
        uint256 total = basket.totalUnits();
        vm.expectRevert(); // a route that misses the bound reverts; the batch stays open (review H-1)
        _settle(0, _sellRoutes(basket, 5 * SELL_LOT, 9_800));
        assertEq(uint8(_status(0, b0)), uint8(PrivacyVault.Status.Open));
        assertEq(basket.totalUnits(), total);
        assertEq(vault.owedUnits(0), 10 * 0.24975e18);
        assertEq(vault.openSellEscrow(0), 5 * SELL_LOT);
    }

    function test_O1_staleOracleFails() public {
        _fiveBuys();
        _skip(WINDOW);
        feedA.set(200e8, vm.getBlockTimestamp() - 1 days - 1 hours - 1);
        _settle(0, _buyRoutes(basket, 5 * (BUY_LOT - 25e3), 10_000));
        assertEq(uint8(_status(0, 0)), uint8(PrivacyVault.Status.Failed));
    }

    function test_O1_badAnswersFail() public {
        int256[3] memory answers = [int256(0), -1, 200e8];
        for (uint256 k; k < 3; ++k) {
            _fiveBuys();
            _skip(WINDOW);
            feedA.set(answers[k], vm.getBlockTimestamp());
            if (k == 2) feedA.setIncomplete();
            uint256 id = vault.currentBatch(0);
            _settle(0, _buyRoutes(basket, 5 * (BUY_LOT - 25e3), 10_000));
            assertEq(uint8(_status(0, id)), uint8(PrivacyVault.Status.Failed));
            feedA.set(200e8, vm.getBlockTimestamp());
        }
        // the USDG feed counts too
        _fiveBuys();
        _skip(WINDOW);
        feedU.set(0, vm.getBlockTimestamp());
        uint256 last = vault.currentBatch(0);
        _settle(0, _buyRoutes(basket, 5 * (BUY_LOT - 25e3), 10_000));
        assertEq(uint8(_status(0, last)), uint8(PrivacyVault.Status.Failed));
    }

    function test_S5_gasStarvationReverts() public {
        _fiveBuys();
        _skip(WINDOW);
        Route[] memory r = _buyRoutes(basket, 5 * (BUY_LOT - 25e3), 10_000);
        vm.expectRevert(PrivacyVault.SettleGasTooLow.selector);
        vault.settle{gas: 4_000_000}(0, r);
        assertEq(uint8(_status(0, 0)), uint8(PrivacyVault.Status.Open));
    }

    function test_O5_onlyVaultCallsBasket() public {
        vm.expectRevert(PrivacyBasket.NotVault.selector);
        basket.buy(1, new Route[](0));
        vm.expectRevert(PrivacyBasket.NotVault.selector);
        basket.sell(1, new Route[](0));
        vm.expectRevert(PrivacyVault.NotSelf.selector);
        vault.executeSettle(address(basket), 1, 1, new Route[](0));
    }

    function test_O6_routeWithWrongTokenFails() public {
        _fiveBuys();
        _skip(WINDOW);
        Route[] memory r = _buyRoutes(basket, 5 * (BUY_LOT - 25e3), 10_000);
        r[0].tokenIn = address(tokA);
        vm.expectRevert(); // a route that misses the bound reverts; the batch stays open (review H-1)
        _settle(0, r);
        assertEq(uint8(_status(0, 0)), uint8(PrivacyVault.Status.Open));
    }

    function test_O6_routeOverspendFails() public {
        _fiveBuys();
        _skip(WINDOW);
        Route[] memory r = _buyRoutes(basket, 5 * (BUY_LOT - 25e3), 10_000);
        r[1].amountIn += 1; // total above usdgIn
        vm.expectRevert(); // a route that misses the bound reverts; the batch stays open (review H-1)
        _settle(0, r);
        assertEq(uint8(_status(0, 0)), uint8(PrivacyVault.Status.Open));
    }

    function test_O6_sellRouteCannotTakeMoreThanShare() public {
        _unitsFromBuys(10);
        uint256 b0 = vault.currentBatch(0);
        for (uint256 i; i < 5; ++i) _sell(0, 0);
        _skip(WINDOW);
        Route[] memory r = _sellRoutes(basket, 5 * SELL_LOT, 10_000);
        r[0].amountIn += 1;
        vm.expectRevert(); // a route that misses the bound reverts; the batch stays open (review H-1)
        _settle(0, r);
        assertEq(uint8(_status(0, b0)), uint8(PrivacyVault.Status.Open));
    }

    function test_reentrancyFromRouteFails() public {
        _fiveBuys();
        _skip(WINDOW);
        lifi.setReenter(address(vault), abi.encodeCall(PrivacyVault.pushFees, ()));
        vm.expectRevert(); // a route that misses the bound reverts; the batch stays open (review H-1)
        _settle(0, _buyRoutes(basket, 5 * (BUY_LOT - 25e3), 10_000));
        assertEq(uint8(_status(0, 0)), uint8(PrivacyVault.Status.Open));
    }

    function test_S3_expire() public {
        _deposit(alice, 100e6);
        _buy(0, 0);
        _buy(0, 0);
        vm.expectRevert(PrivacyVault.NotExpirable.selector);
        vault.expire(0);
        _skip(MAX_WAIT);
        vault.expire(0);
        assertEq(uint8(_status(0, 0)), uint8(PrivacyVault.Status.Failed));
        assertEq(vault.batch(0, 0).failReason, 2);
        assertEq(vault.owedUsdg(), 2 * BUY_LOT);
        vault.claim(_ids(0, 2));
        assertEq(vault.owedUsdg(), 0);
    }

    function test_S3_readyBatchExpiresOnlyAfterMaxWait() public {
        _fiveBuys();
        _skip(WINDOW);
        vm.expectRevert(PrivacyVault.NotExpirable.selector);
        vault.expire(0);
        _skip(MAX_WAIT);
        vault.expire(0);
    }

    function test_S3_emptyBatchClockStartsAtFirstOrder() public {
        _skip(10 days);
        _deposit(alice, 100e6);
        _buy(0, 0);
        vm.expectRevert(PrivacyVault.NotExpirable.selector);
        vault.expire(0);
    }

    function test_claimBeforeFinalReverts() public {
        _deposit(alice, 100e6);
        _buy(0, 0);
        vm.expectRevert(abi.encodeWithSelector(PrivacyVault.NotFinal.selector, 0));
        vault.claim(_ids(0, 1));
    }

    function test_noBuyers_sellersNeverLoseUnitsToEmptySide() public {
        _unitsFromBuys(10);
        uint256 b0 = vault.currentBatch(0);
        for (uint256 i; i < 5; ++i) _sell(0, 0);
        _skip(WINDOW);
        _settle(0, _sellRoutes(basket, 5 * SELL_LOT, 10_000));
        assertEq(vault.batch(0, b0).unitsPerBuy, 0);
        assertGt(vault.batch(0, b0).usdgPerSell, 0);
    }

    // ================================================================== tokens (O-7)

    function test_O7_feeOnTransferComponentFailsBuy() public {
        PBFeeToken fot = new PBFeeToken();
        PBAggregator f = new PBAggregator(8, 100e8);
        address[] memory toks = new address[](1);
        toks[0] = address(fot);
        uint256[] memory q = new uint256[](1);
        q[0] = 1e18;
        PrivacyBasket.FeedConfig[] memory fc = new PrivacyBasket.FeedConfig[](1);
        fc[0] = PrivacyBasket.FeedConfig(address(f), 1 days);
        vm.prank(admin);
        (uint256 id, address b) = factory.create("Fot", "QFOT", toks, q, fc, 30);
        _deposit(alice, 1000e6);
        for (uint256 i; i < 5; ++i) _buy(id, 0);
        _skip(WINDOW);
        uint256 net = 5 * (BUY_LOT - 25e3);
        Route[] memory r = new Route[](1);
        // mint at fair rate: the mock mints (no transfer fee on mint), so simulate the FoT loss by a 1% short route
        r[0] = Route(address(usdg), net, lifiData(address(usdg), net, address(fot), net * 1e12 / 100 * 99 / 100, b));
        vm.expectRevert(); // a route that misses the bound reverts; the batch stays open (review H-1)
        _settle(id, r);
        assertEq(uint8(_status(id, 0)), uint8(PrivacyVault.Status.Open));
    }

    function test_O7_pausedComponentFailsSell() public {
        PBPausableToken pt = new PBPausableToken();
        PBAggregator f = new PBAggregator(8, 100e8);
        address[] memory toks = new address[](1);
        toks[0] = address(pt);
        uint256[] memory q = new uint256[](1);
        q[0] = 1e18;
        PrivacyBasket.FeedConfig[] memory fc = new PrivacyBasket.FeedConfig[](1);
        fc[0] = PrivacyBasket.FeedConfig(address(f), 1 days);
        vm.prank(admin);
        (uint256 id, address b) = factory.create("Paus", "QPAU", toks, q, fc, 100);
        _deposit(alice, 1000e6);
        for (uint256 i; i < 10; ++i) _buy(id, 0);
        _skip(WINDOW);
        uint256 net = 10 * (BUY_LOT - 25e3);
        Route[] memory r = new Route[](1);
        r[0] = Route(address(usdg), net, lifiData(address(usdg), net, address(pt), net * 1e12 / 100, b));
        _settle(id, r);
        assertEq(uint8(_status(id, 0)), uint8(PrivacyVault.Status.Settled));
        for (uint256 i; i < 5; ++i) _sell(id, 0);
        _skip(WINDOW);
        pt.setPaused(true);
        Route[] memory s = new Route[](1);
        uint256 units = 5 * SELL_LOT;
        s[0] = Route(address(pt), units, lifiData(address(pt), units, address(usdg), units * 100 / 1e12, b));
        vm.expectRevert(); // a route that misses the bound reverts; the batch stays open (review H-1)
        _settle(id, s);
        assertEq(uint8(_status(id, 1)), uint8(PrivacyVault.Status.Open));
        // withdrawals of USDG are unaffected
        PrivacyVault.SpendProof memory p = _proof(uint160(USDG_ADDR), 1e6, 0);
        vault.withdraw(p, PrivacyVault.WithdrawArgs(alice, false, 0, 1e6, address(0)), "", ct(), ct());
    }

    // ================================================================== pause and admin (S-9, X-*)

    function test_S9_pauseOnlyStopsDepositAndOrder() public {
        _fiveBuys();
        vm.prank(guardian);
        vault.pause();
        usdg.mint(alice, 1e6);
        vm.startPrank(alice);
        usdg.approve(address(vault), 1e6);
        vm.expectRevert(PrivacyVault.IsPaused.selector);
        vault.deposit(1, 1e6, ct());
        vm.stopPrank();
        PrivacyVault.SpendProof memory p = _proof(uint160(USDG_ADDR), BUY_LOT, 0);
        vm.expectRevert(PrivacyVault.IsPaused.selector);
        vault.placeOrder(p, PrivacyVault.OrderArgs(0, 1, address(0)), ct(), ct(), ct());
        // everything else works
        _skip(WINDOW);
        _settle(0, _buyRoutes(basket, 5 * (BUY_LOT - 25e3), 10_000));
        vault.claim(_ids(0, 5));
        vault.pushFees();
        PrivacyVault.SpendProof memory w = _proof(uint160(USDG_ADDR), 1e6, 0);
        vault.withdraw(w, PrivacyVault.WithdrawArgs(alice, false, 0, 1e6, address(0)), "", ct(), ct());
        PrivacyVault.SpendProof memory m = _proof(uint160(USDG_ADDR), 0, 0);
        vault.merge(m, address(0), ct(), ct());
        // expire works while paused
        _deposit2Paused();
    }

    function _deposit2Paused() internal {
        vm.prank(admin);
        vault.unpause();
        _buy(0, 0);
        vm.prank(guardian);
        vault.pause();
        _skip(MAX_WAIT);
        vault.expire(0);
    }

    function test_X4_roles() public {
        vm.expectRevert(PrivacyVault.NotGuardian.selector);
        vault.pause();
        vm.prank(guardian);
        vm.expectRevert(PrivacyVault.NotAdmin.selector);
        vault.unpause();
        vm.prank(admin);
        vault.pause();
        vm.prank(admin);
        vault.unpause();
        vm.expectRevert(PrivacyVault.NotAdmin.selector);
        vault.setAdmin(alice);
        vm.prank(admin);
        vm.expectRevert(PrivacyVault.BadParams.selector);
        vault.setGuardian(address(0));
        vm.expectRevert(PrivacyVault.NotFactory.selector);
        vault.registerBasket(address(basket));
        address[] memory t = new address[](0);
        uint256[] memory q = new uint256[](0);
        PrivacyBasket.FeedConfig[] memory f = new PrivacyBasket.FeedConfig[](0);
        vm.expectRevert();
        factory.create("x", "x", t, q, f, 100);
    }

    /// @dev X-1: every privileged action leaves every user liability and holding unchanged.
    function test_X1_privilegedCallsMoveNoFunds() public {
        _unitsFromBuys(10);
        _deposit(alice, 50e6);
        for (uint256 i; i < 3; ++i) _buy(0, 0);
        uint256[7] memory snap = _snapshot();
        vm.startPrank(admin);
        vault.pause();
        vault.unpause();
        vault.setGuardian(makeAddr("g2"));
        _createBasketAsAdmin();
        vault.setAdmin(makeAddr("a2"));
        vm.stopPrank();
        vm.prank(makeAddr("g2"));
        vault.pause();
        uint256[7] memory after_ = _snapshot();
        for (uint256 i; i < 7; ++i) assertEq(after_[i], snap[i]);
    }

    function _createBasketAsAdmin() internal {
        address[] memory toks = new address[](1);
        toks[0] = address(tokA);
        uint256[] memory q = new uint256[](1);
        q[0] = 1e18;
        PrivacyBasket.FeedConfig[] memory f = new PrivacyBasket.FeedConfig[](1);
        f[0] = PrivacyBasket.FeedConfig(address(feedA), 1 days);
        factory.create("A only", "QA", toks, q, f, 100);
    }

    function _snapshot() internal view returns (uint256[7] memory s) {
        s = [
            usdg.balanceOf(address(vault)),
            tokA.balanceOf(address(basket)),
            tokB.balanceOf(address(basket)),
            basket.totalUnits(),
            vault.openBuyEscrow(),
            vault.owedUnits(0),
            vault.feesOwed()
        ];
    }

    function test_X3_constructorBounds() public {
        address[] memory toks = new address[](1);
        toks[0] = address(tokA);
        uint256[] memory q = new uint256[](1);
        q[0] = 1e18;
        PrivacyBasket.FeedConfig[] memory f = new PrivacyBasket.FeedConfig[](1);
        f[0] = PrivacyBasket.FeedConfig(address(feedA), 1 days);
        vm.startPrank(admin);
        vm.expectRevert(PrivacyBasket.BadRecipe.selector);
        factory.create("x", "x", toks, q, f, 29);
        vm.expectRevert(PrivacyBasket.BadRecipe.selector);
        factory.create("x", "x", toks, q, f, 301);
        f[0].maxAge = 2 days + 1;
        vm.expectRevert(abi.encodeWithSelector(PrivacyBasket.BadFeed.selector, address(feedA)));
        factory.create("x", "x", toks, q, f, 100);
        f[0].maxAge = 1 days;
        toks[0] = address(usdg);
        vm.expectRevert(PrivacyBasket.BadRecipe.selector);
        factory.create("x", "x", toks, q, f, 100);
        vm.stopPrank();
    }

    function test_X2_basketIsImmutable() public view {
        assertEq(basket.slipBps(), 100);
        assertEq(basket.componentCount(), 2);
        assertEq(basket.component(0).qty, 0.25e18);
    }

    // ================================================================== fees and fee sink (A-9, X-5, X-6)

    function test_A9_pushFeesGoesToSinkOnly() public {
        _fiveBuys();
        _skip(WINDOW);
        _settle(0, _buyRoutes(basket, 5 * (BUY_LOT - 25e3), 10_000));
        vm.prank(makeAddr("anyone"));
        vault.pushFees();
        assertEq(usdg.balanceOf(address(sink)), 125e3);
        assertEq(vault.feesOwed(), 0);
        // X-5: buyback disabled, anyone forwards to treasury
        vm.expectRevert(CalyxFeeSink.BuybackDisabled.selector);
        sink.buyback(1, "", 0);
        sink.forwardToTreasury();
        assertEq(usdg.balanceOf(treasury), 125e3);
    }

    function test_X6_buybackBurnsAndIsCapped() public {
        PBToken calyx = new PBToken("CALYX", 18);
        address op = makeAddr("operator");
        CalyxFeeSink s = new CalyxFeeSink(address(usdg), address(calyx), address(lifi), treasury, op, true, 100e6, 1 hours);
        usdg.mint(address(s), 500e6);
        vm.expectRevert(CalyxFeeSink.NotOperator.selector);
        s.buyback(10e6, "", 0);
        vm.expectRevert(CalyxFeeSink.NotOperator.selector);
        s.forwardToTreasury();
        vm.startPrank(op);
        vm.expectRevert(CalyxFeeSink.TooMuch.selector);
        s.buyback(101e6, "", 0);
        bytes memory route = lifiData(address(usdg), 50e6, address(calyx), 1000e18, address(s));
        uint256 burned = s.buyback(50e6, route, 900e18);
        assertEq(burned, 1000e18);
        assertEq(calyx.balanceOf(s.BURN()), 1000e18);
        assertEq(calyx.balanceOf(address(s)), 0);
        vm.expectRevert(CalyxFeeSink.TooSoon.selector);
        s.buyback(50e6, route, 0);
        _skip(1 hours);
        bytes memory cheap = lifiData(address(usdg), 50e6, address(calyx), 10e18, address(s));
        vm.expectRevert(abi.encodeWithSelector(CalyxFeeSink.TooLittle.selector, 10e18, 900e18));
        s.buyback(50e6, cheap, 900e18);
        vm.stopPrank();
    }

    // ================================================================== tree (N-10, rollover)

    function test_rootAfterInsertsMatchesFixtureTree() public {
        string memory json = vm.readFile("test/fixtures/privacy-baskets.json");
        for (uint256 i; i < 4; ++i) {
            uint256 npk = vm.parseJsonUint(json, string.concat(".deposits[", vm.toString(i), "].npk"));
            uint256 amount = vm.parseJsonUint(json, string.concat(".deposits[", vm.toString(i), "].amount"));
            usdg.mint(alice, amount);
            vm.startPrank(alice);
            usdg.approve(address(vault), amount);
            vault.deposit(npk, amount, ct());
            vm.stopPrank();
        }
        assertEq(vault.lastRoot(), vm.parseJsonUint(json, ".rootAfterDeposits"));
    }
    // ================================================================== review fixes (H-1, M-1, M-2, L-1, L-6)

    function test_H1_griefCannotFailBatch() public {
        _fiveBuys();
        _skip(WINDOW);
        vm.expectRevert();
        _settle(0, new Route[](0));
        assertEq(uint8(_status(0, 0)), uint8(PrivacyVault.Status.Open));
        _settle(0, _buyRoutes(basket, 5 * (BUY_LOT - 25e3), 10_000));
        assertEq(uint8(_status(0, 0)), uint8(PrivacyVault.Status.Settled));
    }

    function test_M2_ordersNeverJoinAReadyBatch() public {
        _fiveBuys();
        _skip(WINDOW);
        assertTrue(vault.isReady(0));
        uint256 late = _sell(0, 0);
        assertEq(vault.order(late).batchId, 1);
        assertEq(vault.batch(0, 0).nSell, 0);
        _settle(0, _buyRoutes(basket, 5 * (BUY_LOT - 25e3), 10_000));
        assertEq(vault.currentBatch(0), 1);
        assertEq(vault.batch(0, 1).nSell, 1);
    }

    function test_L6_orderClosesAnExpirableBatchFirst() public {
        _deposit(alice, 100e6);
        _buy(0, 0);
        _skip(MAX_WAIT);
        uint256 id = _buy(0, 0);
        assertEq(uint8(_status(0, 0)), uint8(PrivacyVault.Status.Failed));
        assertEq(vault.order(id).batchId, 1);
    }

    function test_L1_buyRoutesMustSpendTheWholeRemainder() public {
        _fiveBuys();
        _skip(WINDOW);
        Route[] memory r = _buyRoutes(basket, 5 * (BUY_LOT - 25e3) - 2, 10_100);
        vm.expectRevert();
        _settle(0, r);
    }

    function test_M1_ethRouteIsBound() public {
        _deposit(alice, 100e6);
        vm.deal(address(lifi), 1 ether);
        address recipient = makeAddr("fresh");
        PrivacyVault.SpendProof memory p = _proof(uint160(USDG_ADDR), 10e6, 0);
        PrivacyVault.WithdrawArgs memory a = PrivacyVault.WithdrawArgs(recipient, true, 0.004 ether, 10e6, address(0));
        bytes memory route = lifiData(address(usdg), 10e6, address(0), 0.004 ether, recipient);
        bytes memory other = lifiData(address(usdg), 10e6, address(0), 0.0041 ether, recipient);
        bytes memory c = ct();
        assertTrue(vault.extHashWithdraw(a, 0, route, c, c) != vault.extHashWithdraw(a, 0, other, c, c));
        // a route that spends less than the amount is refused
        bytes memory partialSpend = lifiData(address(usdg), 9e6, address(0), 0.004 ether, recipient);
        vm.expectRevert(PrivacyVault.RouteOverspent.selector);
        vault.withdraw(p, a, partialSpend, c, c);
        // a USDG withdrawal carries no route
        PrivacyVault.SpendProof memory q = _proof(uint160(USDG_ADDR), 10e6, 0);
        vm.expectRevert(PrivacyVault.BadParams.selector);
        vault.withdraw(q, PrivacyVault.WithdrawArgs(recipient, false, 0, 10e6, address(0)), route, c, c);
    }
}

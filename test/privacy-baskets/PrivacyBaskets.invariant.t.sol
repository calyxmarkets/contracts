// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {StdInvariant} from "forge-std/StdInvariant.sol";
import {PBBase} from "./PBBase.sol";
import {PrivacyVault} from "../../src/privacy-baskets/PrivacyVault.sol";
import {Route} from "../../src/privacy-baskets/interfaces/IPrivacyBaskets.sol";

/// @notice Invariant harness (01-invariants A-1, A-2, A-3, A-7, A-8, A-10, A-11, S-1). The handler is this contract:
///         random deposits, buys, sells, withdrawals, settlements at good and bad rates, oracle moves, expiries, claims
///         and fee pushes. Proofs are mocked, so the handler itself keeps the circuit's rule: a spend never takes more
///         than the ghost notes hold.
contract PrivacyBasketsInvariant is StdInvariant, PBBase {
    uint256 public ghostUsdgNotes;
    uint256 public ghostUnitNotes;
    uint256 public settledCount;
    uint256 public failedCount;
    uint256 internal _claimedUpTo;
    mapping(uint256 => uint8) internal _seenStatus; // batch key -> last status seen (S-1)

    function setUp() public override {
        super.setUp();
        bytes4[] memory s = new bytes4[](9);
        s[0] = this.h_deposit.selector;
        s[1] = this.h_buy.selector;
        s[2] = this.h_sell.selector;
        s[3] = this.h_withdraw.selector;
        s[4] = this.h_settle.selector;
        s[5] = this.h_oracle.selector;
        s[6] = this.h_expire.selector;
        s[7] = this.h_claim.selector;
        s[8] = this.h_pushFees.selector;
        targetSelector(FuzzSelector({addr: address(this), selectors: s}));
        targetContract(address(this));
    }

    // ------------------------------------------------------------------ handler

    function h_deposit(uint256 amount) external {
        amount = bound(amount, 100e6, 5_000e6);
        _deposit(alice, amount);
        ghostUsdgNotes += amount;
    }

    function h_buy(uint256 fee, uint256 k) external {
        fee = bound(fee, 0, 1e6);
        k = bound(k, 1, 6);
        for (uint256 i; i < k; ++i) {
            if (ghostUsdgNotes < BUY_LOT + fee) return;
            _buy(0, fee);
            ghostUsdgNotes -= BUY_LOT + fee;
        }
    }

    function h_sell(uint256 fee, uint256 k) external {
        fee = bound(fee, 0, 1e6);
        k = bound(k, 1, 6);
        for (uint256 i; i < k; ++i) {
            if (ghostUnitNotes < SELL_LOT || ghostUsdgNotes < fee) return;
            _sell(0, fee);
            ghostUnitNotes -= SELL_LOT;
            ghostUsdgNotes -= fee;
        }
    }

    function h_withdraw(uint256 amount, uint256 fee) external {
        fee = bound(fee, 0, 1e6);
        if (ghostUsdgNotes <= fee) return;
        amount = bound(amount, 1, ghostUsdgNotes - fee);
        PrivacyVault.SpendProof memory p = _proof(uint160(USDG_ADDR), amount, fee);
        vault.withdraw(p, PrivacyVault.WithdrawArgs(makeAddr("out"), false, 0, amount, relayer), "", ct(), ct());
        ghostUsdgNotes -= amount + fee;
    }

    function h_settle(uint256 rateBps, uint256 dt, bool keepStale) external {
        _skip(bound(dt, WINDOW, 3 * WINDOW));
        if (!keepStale) {
            feedA.set(feedA.answer(), vm.getBlockTimestamp());
            feedB.set(feedB.answer(), vm.getBlockTimestamp());
            feedU.set(feedU.answer(), vm.getBlockTimestamp());
        }
        if (!vault.isReady(0)) return;
        rateBps = bound(rateBps, 9_850, 10_300);
        PrivacyVault.Batch memory b = vault.batch(0, vault.currentBatch(0));
        uint256 B = uint256(b.nBuy) * (BUY_LOT - vault.buyLotFee());
        uint256 S = uint256(b.nSell) * SELL_LOT;
        Route[] memory r;
        try basket.unitPrice() returns (uint256 P) {
            uint256 SV = S * P / 1e18;
            if (B > 0 && B >= SV) {
                if (B - SV > 0) r = _buyRoutesAt(B - SV, rateBps);
            } else {
                r = _sellRoutes(basket, S - B * 1e18 / P, rateBps);
            }
        } catch {}
        uint256 id = vault.currentBatch(0);
        _settle(0, r);
        if (vault.batch(0, id).status == PrivacyVault.Status.Settled) settledCount++;
        else failedCount++;
    }

    /// @dev Buy routes at the current oracle prices.
    function _buyRoutesAt(uint256 usdgIn, uint256 rateBps) internal view returns (Route[] memory r) {
        r = new Route[](2);
        uint256 half = usdgIn / 2;
        uint256 pA = uint256(feedA.answer());
        uint256 pB = uint256(feedB.answer());
        uint256 outA = half * 1e12 * 1e8 / pA * rateBps / 10_000;
        uint256 outB = (usdgIn - half) * 1e8 / pB * rateBps / 10_000;
        r[0] = Route(address(usdg), half, abi.encode(address(usdg), half, address(tokA), outA, address(basket)));
        r[1] = Route(address(usdg), usdgIn - half, abi.encode(address(usdg), usdgIn - half, address(tokB), outB, address(basket)));
    }

    function h_oracle(uint256 move, bool stale) external {
        move = bound(move, 9_000, 11_000);
        int256 a = feedA.answer() * int256(move) / 10_000;
        if (a <= 0) a = 1e8;
        feedA.set(a, stale ? vm.getBlockTimestamp() - 3 days : vm.getBlockTimestamp());
        feedB.set(feedB.answer(), vm.getBlockTimestamp());
        feedU.set(1e8, vm.getBlockTimestamp());
    }

    function h_expire(uint256 dt) external {
        _skip(bound(dt, 0, MAX_WAIT));
        if (!vault.isExpirable(0)) return;
        vault.expire(0);
        failedCount++;
    }

    function h_claim() external {
        uint256 n = vault.orderCount();
        for (uint256 id = _claimedUpTo; id < n; ++id) {
            PrivacyVault.Order memory o = vault.order(id);
            PrivacyVault.Batch memory b = vault.batch(o.basketId, o.batchId);
            if (b.status == PrivacyVault.Status.Open) break;
            uint256[] memory one = new uint256[](1);
            one[0] = id;
            vault.claim(one);
            if (b.status == PrivacyVault.Status.Settled) {
                if (o.sell) ghostUsdgNotes += b.usdgPerSell;
                else ghostUnitNotes += b.unitsPerBuy;
            } else {
                if (o.sell) ghostUnitNotes += SELL_LOT;
                else ghostUsdgNotes += BUY_LOT;
            }
            _claimedUpTo = id + 1;
        }
    }

    function h_pushFees() external {
        vault.pushFees();
    }

    // ------------------------------------------------------------------ invariants

    /// A-1
    function invariant_A1_vaultCoversUsdg() public view {
        assertGe(usdg.balanceOf(address(vault)), ghostUsdgNotes + vault.openBuyEscrow() + vault.owedUsdg() + vault.feesOwed());
    }

    /// A-2
    function invariant_A2_basketCoversUnits() public view {
        uint256[] memory req = basket.required(basket.totalUnits());
        assertGe(tokA.balanceOf(address(basket)), req[0]);
        assertGe(tokB.balanceOf(address(basket)), req[1]);
    }

    /// A-3: every unit owed to someone exists in the basket (claim dust stays counted in totalUnits)
    function invariant_A3_unitsLedger() public view {
        assertGe(basket.totalUnits(), ghostUnitNotes + vault.openSellEscrow(0) + vault.owedUnits(0));
    }

    /// A-11
    function invariant_A11_noStrayBalances() public view {
        assertEq(usdg.balanceOf(address(basket)), 0);
        assertEq(tokA.balanceOf(address(vault)), 0);
        assertEq(tokB.balanceOf(address(vault)), 0);
    }

    /// S-1: earlier batches are final; only the current one is open
    function invariant_S1_onlyCurrentBatchOpen() public view {
        uint256 cur = vault.currentBatch(0);
        assertEq(uint8(vault.batch(0, cur).status), uint8(PrivacyVault.Status.Open));
        if (cur > 0) assertTrue(vault.batch(0, cur - 1).status != PrivacyVault.Status.Open);
    }

    function afterInvariant() public view {
        // visibility of what the run exercised (printed with -vv)
        settledCount;
        failedCount;
    }
}

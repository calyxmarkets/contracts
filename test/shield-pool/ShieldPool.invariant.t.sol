// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {console2} from "forge-std/console2.sol";
import {ShieldPoolBase} from "./ShieldPoolBase.sol";
import {ShieldPoolHandler} from "./ShieldPoolHandler.sol";
import {Batch, BatchStatus, Order} from "../../src/shield-pool/interfaces/IShieldPoolTypes.sol";

contract ShieldPoolInvariantTest is ShieldPoolBase {
    ShieldPoolHandler internal h;

    function setUp() public override {
        super.setUp();
        h = new ShieldPoolHandler(pool, verifier, pm, usdg, weth, ethFeed, usdgFeed, admin, guardian);
        targetContract(address(h));
        bytes4[] memory s = new bytes4[](21);
        s[20] = h.poolCapacity.selector;
        // weights by repetition: money paths most often
        s[0] = h.deposit.selector;
        s[1] = h.deposit.selector;
        s[2] = h.deposit.selector;
        s[3] = h.transfer.selector;
        s[4] = h.withdraw.selector;
        s[5] = h.withdraw.selector;
        s[6] = h.placeOrder.selector;
        s[7] = h.placeOrder.selector;
        s[8] = h.placeOrder.selector;
        s[9] = h.placeOrder.selector;
        s[10] = h.warp.selector;
        s[11] = h.warp.selector;
        s[12] = h.settle.selector;
        s[13] = h.settle.selector;
        s[14] = h.claim.selector;
        s[15] = h.claim.selector;
        s[16] = h.moveDex.selector;
        s[17] = h.moveOracle.selector;
        s[18] = h.stale.selector;
        s[19] = h.replay.selector;
        targetSelector(FuzzSelector({addr: address(h), selectors: s}));
    }

    // ------------------------------------------------------------------ invariants

    function _solvent() internal view {
        assertGe(usdg.balanceOf(address(pool)), h.owed(address(usdg)), "A-1 USDG");
        assertGe(weth.balanceOf(address(pool)), h.owed(address(weth)), "A-1 WETH");
    }

    function _executorEmpty() internal view {
        address ex = pool.executor();
        assertEq(usdg.balanceOf(ex) + weth.balanceOf(ex) + ex.balance, 0, "A-9");
    }

    function _batches() internal view {
        uint64[] memory bs = h.batches();
        uint256[] memory ids = h.orders();
        for (uint256 i; i < bs.length; ++i) {
            Batch memory b = pool.batch(0, bs[i]);
            if (b.status == BatchStatus.Open) continue;
            uint256[2] memory sum;
            uint256[2] memory ref;
            uint256[2] memory inSum;
            for (uint256 j; j < ids.length; ++j) {
                Order memory o = pool.order(ids[j]);
                if (o.batchId != bs[i]) continue;
                (, uint256 amt,, uint256 ra) = pool.claimable(ids[j]);
                sum[o.dir] += amt;
                ref[o.dir] += ra;
                inSum[o.dir] += o.amountIn;
            }
            assertEq(inSum[0], b.totalIn[0], "escrow total dir 0");
            assertEq(inSum[1], b.totalIn[1], "escrow total dir 1");
            if (b.status == BatchStatus.Settled) {
                assertLe(sum[0], b.totalOut[0], "A-6 dir 0");
                assertLe(sum[1], b.totalOut[1], "A-6 dir 1");
                assertLe(ref[0], b.refundIn[0], "A-6 refund dir 0");
                assertLe(ref[1], b.refundIn[1], "A-6 refund dir 1");
                assertTrue(b.refundIn[0] == 0 || b.refundIn[1] == 0, "A-10 only the excess side is refunded");
                assertLe(uint256(b.refundIn[0]), b.totalIn[0], "A-10 refund within escrow 0");
                assertLe(uint256(b.refundIn[1]), b.totalIn[1], "A-10 refund within escrow 1");
            } else {
                assertEq(sum[0], 0, "A-7 no output dir 0");
                assertEq(sum[1], 0, "A-7 no output dir 1");
                assertEq(ref[0], b.totalIn[0], "A-7 dir 0");
                assertEq(ref[1], b.totalIn[1], "A-7 dir 1");
            }
        }
        assertEq(h.nTransitionViolation(), 0, "S-1");
    }

    /// forge-config: default.invariant.runs = 48
    /// forge-config: default.invariant.depth = 40
    function invariant_all() public view {
        _solvent();
        _executorEmpty();
        _batches();
    }

    // ------------------------------------------------------------------ deterministic deep run

    /// forge-config: default.fuzz.runs = 1
    function test_deep_run() public {
        uint256 r = 0x5eed;
        for (uint256 step; step < 2500; ++step) {
            r = uint256(keccak256(abi.encode(r, step)));
            uint256 w = r % 100;
            uint256 a = r >> 8;
            uint256 b = r >> 72;
            uint256 c = r >> 136;
            if (w < 16) h.deposit(a, b);
            else if (w < 24) h.transfer(a, b, c);
            else if (w < 34) h.withdraw(a, b, c, (c & 1) == 1);
            else if (w < 54) h.placeOrder(a, b, c);
            else if (w < 66) h.warp(a % 900);
            else if (w < 76) h.settle(a);
            else if (w < 86) h.claim(a, b);
            else if (w < 89) h.moveDex(a);
            else if (w < 91) h.poolCapacity(a);
            else if (w < 95) h.moveOracle(a);
            else if (w < 96) h.stale();
            else if (w < 98) h.replay();
            else h.togglePause((a & 3) == 0 && !pool.paused());
            if (step % 250 == 249) {
                _solvent();
                _executorEmpty();
                _batches();
            }
        }
        // drain: end every batch, settle and claim everything, then check once more
        vm.warp(block.timestamp + 1200);
        for (uint256 i; i < 200; ++i) {
            h.settle(i);
        }
        for (uint256 i; i < 400; ++i) {
            h.claim(i * 7, 5);
        }
        _solvent();
        _executorEmpty();
        _batches();
        console2.log("deposits", h.nDeposit(), "transfers", h.nTransfer());
        console2.log("withdraws", h.nWithdraw(), "orders", h.nOrder());
        console2.log("settled", h.nSettled(), "failed", h.nFailed());
        console2.log("claims", h.nClaim(), "replays rejected", h.nReplayRejected());
        console2.log("partial fills (output + refund)", h.nPartial());
        assertGt(h.nSettled(), 0, "no settled batch reached");
        assertGt(h.nFailed(), 0, "no failed batch reached");
        assertGt(h.nClaim(), 0, "no claim reached");
        assertGt(h.nPartial(), 0, "no partial fill reached");
        assertGt(h.nReplayRejected(), 0, "no replay tried");
    }
}

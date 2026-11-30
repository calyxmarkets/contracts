// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {Vm} from "forge-std/Vm.sol";
import {stdStorage, StdStorage} from "forge-std/StdStorage.sol";
import {PBBase} from "./PBBase.sol";
import {PrivacyVault} from "../../src/privacy-baskets/PrivacyVault.sol";
import {Route} from "../../src/privacy-baskets/interfaces/IPrivacyBaskets.sol";

/// @notice 01-invariants P-1..P-3 and the tree rollover (N-12): after a deposit, nothing written to storage, emitted
///         or sent as calldata by order, settle, claim, merge or withdraw contains the depositor's address.
contract PrivacyTest is PBBase {
    using stdStorage for StdStorage;

    bytes20 internal who;

    function _containsWho(bytes memory b) internal view returns (bool) {
        if (b.length < 20) return false;
        for (uint256 i; i + 20 <= b.length; ++i) {
            bool eq = true;
            for (uint256 j; j < 20; ++j) {
                if (b[i + j] != who[j]) {
                    eq = false;
                    break;
                }
            }
            if (eq) return true;
        }
        return false;
    }

    function _checkLogs(Vm.Log[] memory logs) internal view {
        for (uint256 i; i < logs.length; ++i) {
            for (uint256 t; t < logs[i].topics.length; ++t) {
                assertFalse(_containsWho(abi.encodePacked(logs[i].topics[t])), "topic leaks depositor");
            }
            assertFalse(_containsWho(logs[i].data), "event data leaks depositor");
        }
    }

    function _checkWrites(address target) internal {
        (, bytes32[] memory writes) = vm.accesses(target);
        for (uint256 i; i < writes.length; ++i) {
            assertFalse(_containsWho(abi.encodePacked(vm.load(target, writes[i]))), "storage leaks depositor");
        }
    }

    function test_P1_P2_noLinkAfterDeposit() public {
        who = bytes20(alice);
        _deposit(alice, 1000e6); // public by design: alice -> vault

        vm.recordLogs();
        vm.record();
        // orders through the relayer, by the same user
        bytes[] memory calls = new bytes[](5);
        for (uint256 i; i < 5; ++i) {
            PrivacyVault.SpendProof memory p = _proof(uint160(USDG_ADDR), BUY_LOT, 0.1e6);
            PrivacyVault.OrderArgs memory a = PrivacyVault.OrderArgs(0, nonce++, relayer);
            calls[i] = abi.encodeCall(PrivacyVault.placeOrder, (p, a, ct(), ct(), ct()));
            vm.prank(relayer);
            vault.placeOrder(p, a, ct(), ct(), ct());
        }
        _skip(WINDOW);
        Route[] memory r = _buyRoutes(basket, 5 * (BUY_LOT - 25e3), 10_000);
        _settle(0, r);
        vault.claim(_ids(0, 5));
        PrivacyVault.SpendProof memory m = _proof(uint160(USDG_ADDR), 0, 0.01e6);
        vm.prank(relayer);
        vault.merge(m, relayer, ct(), ct());
        address fresh = makeAddr("fresh");
        PrivacyVault.SpendProof memory w = _proof(uint160(USDG_ADDR), 100e6, 0.1e6);
        PrivacyVault.WithdrawArgs memory wa = PrivacyVault.WithdrawArgs(fresh, false, 0, 100e6, relayer);
        vm.prank(relayer);
        vault.withdraw(w, wa, "", ct(), ct());

        _checkLogs(vm.getRecordedLogs());
        _checkWrites(address(vault));
        _checkWrites(address(basket));
        for (uint256 i; i < 5; ++i) assertFalse(_containsWho(calls[i]), "calldata leaks depositor");
        assertFalse(_containsWho(abi.encodeCall(PrivacyVault.withdraw, (w, wa, "", ct(), ct()))));
        assertFalse(_containsWho(abi.encodeCall(PrivacyVault.settle, (0, r))));
    }

    /// P-3: two buy orders in one batch differ only in nullifiers, commitments, npkOut and ciphertexts.
    function test_P3_ordersLookAlike() public {
        _deposit(alice, 1000e6);
        _deposit(makeAddr("bob"), 1000e6);
        vm.recordLogs();
        _buy(0, 0.1e6);
        _buy(0, 0.1e6);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        uint256 n;
        bytes32[2] memory batchTopic;
        for (uint256 i; i < logs.length; ++i) {
            if (logs[i].topics[0] == PrivacyVault.OrderPlaced.selector) {
                batchTopic[n] = keccak256(abi.encode(logs[i].topics[2], logs[i].topics[3]));
                n++;
            }
        }
        assertEq(n, 2);
        assertEq(batchTopic[0], batchTopic[1]); // same basket, same batch
        assertEq(vault.order(0).sell, vault.order(1).sell);
    }

    /// N-12: when a tree fills, its last root stays valid forever and a fresh tree starts.
    function test_N12_treeRollover() public {
        stdstore.target(address(vault)).sig("nextLeafIndex()").checked_write(vault.TREE_SIZE() - 1);
        _deposit(alice, 1e6); // last leaf of tree 0
        uint256 finalRoot = vault.lastRoot();
        _deposit(alice, 1e6); // first leaf of tree 1
        assertEq(vault.nextLeafIndex(), vault.TREE_SIZE() + 1);
        assertTrue(vault.isFinalRoot(finalRoot));
        for (uint256 i; i < 501; ++i) _deposit(alice, 1);
        assertTrue(vault.isKnownRoot(finalRoot));
        // the first leaf of tree 1 is the root of a tree holding one leaf
        stdstore.target(address(vault)).sig("nextLeafIndex()").checked_write(2 * vault.TREE_SIZE());
        _deposit(alice, 1e6);
        assertEq(vault.nextLeafIndex(), 2 * vault.TREE_SIZE() + 1);
    }
}

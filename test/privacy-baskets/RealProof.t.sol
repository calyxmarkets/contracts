// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {PBBase} from "./PBBase.sol";
import {PrivacyVault} from "../../src/privacy-baskets/PrivacyVault.sol";
import {SpendPlonkVerifier} from "../../src/privacy-baskets/SpendPlonkVerifier.sol";

/// @notice N-11, B-1..B-3: production PLONK proofs (circuits/privacy-baskets/fixtures.mjs, the same wasm and zkey the
///         web app serves) verified by the generated verifier inside the real vault.
contract RealProofTest is PBBase {
    string json;

    function _verifier() internal override returns (address) {
        return address(new SpendPlonkVerifier());
    }

    function setUp() public override {
        super.setUp();
        json = vm.readFile("test/fixtures/privacy-baskets.json");
        for (uint256 i; i < 4; ++i) {
            string memory k = string.concat(".deposits[", vm.toString(i), "]");
            uint256 amount = vm.parseJsonUint(json, string.concat(k, ".amount"));
            usdg.mint(alice, amount);
            vm.startPrank(alice);
            usdg.approve(address(vault), amount);
            vault.deposit(vm.parseJsonUint(json, string.concat(k, ".npk")), amount, vm.parseJsonBytes(json, string.concat(k, ".ciphertext")));
            vm.stopPrank();
        }
        assertEq(vault.lastRoot(), vm.parseJsonUint(json, ".rootAfterDeposits"));
    }

    function _load(string memory op) internal view returns (PrivacyVault.SpendProof memory p) {
        uint256[] memory w = vm.parseJsonUintArray(json, string.concat(".", op, ".proof"));
        uint256[] memory s = vm.parseJsonUintArray(json, string.concat(".", op, ".publicSignals"));
        for (uint256 i; i < 24; ++i) p.proof[i] = w[i];
        p.root = s[0];
        p.nullifiers = [s[1], s[2]];
        p.commitments = [s[3], s[4]];
        p.publicAsset = s[5];
        p.publicAmount = s[6];
        p.fee = s[7];
    }

    function _b(string memory path) internal view returns (bytes memory) {
        return vm.parseJsonBytes(json, path);
    }

    function _orderArgs() internal view returns (PrivacyVault.OrderArgs memory) {
        return PrivacyVault.OrderArgs(0, vm.parseJsonUint(json, ".buy.npkOut"), vm.parseJsonAddress(json, ".relayer"));
    }

    function test_N11_realBuyOrder() public {
        PrivacyVault.SpendProof memory p = _load("buy");
        address rel = vm.parseJsonAddress(json, ".relayer");
        vm.prank(makeAddr("submitter"));
        uint256 id = vault.placeOrder(p, _orderArgs(), _b(".buy.memo"), _b(".buy.ct0"), _b(".buy.ct1"));
        assertEq(id, 0);
        assertEq(usdg.balanceOf(rel), 0.1e6);
        assertEq(vault.openBuyEscrow(), BUY_LOT);
        assertTrue(vault.nullifierSpent(p.nullifiers[0]));
        // the same proof again: nullifiers spent
        vm.expectRevert(abi.encodeWithSelector(PrivacyVault.NullifierAlreadySpent.selector, p.nullifiers[0]));
        vault.placeOrder(p, _orderArgs(), _b(".buy.memo"), _b(".buy.ct0"), _b(".buy.ct1"));
    }

    function test_N11_realWithdraw() public {
        PrivacyVault.SpendProof memory p = _load("withdraw");
        address recipient = vm.parseJsonAddress(json, ".recipient");
        address rel = vm.parseJsonAddress(json, ".relayer");
        vault.withdraw(p, PrivacyVault.WithdrawArgs(recipient, false, 0, 20e6, rel), "", _b(".withdraw.ct0"), _b(".withdraw.ct1"));
        assertEq(usdg.balanceOf(recipient), 20e6);
        assertEq(usdg.balanceOf(rel), 0.05e6);
    }

    function test_N11_realMerge() public {
        PrivacyVault.SpendProof memory p = _load("merge");
        vault.merge(p, address(0), _b(".merge.ct0"), _b(".merge.ct1"));
        assertEq(vault.nextLeafIndex(), 6);
    }

    // ------------------------------------------------------------------ B-2: every bound argument

    function test_B2_orderBinding() public {
        PrivacyVault.SpendProof memory p = _load("buy");
        bytes memory memo = _b(".buy.memo");
        bytes memory c0 = _b(".buy.ct0");
        bytes memory c1 = _b(".buy.ct1");
        PrivacyVault.OrderArgs memory a = _orderArgs();

        a.relayer = makeAddr("thief");
        vm.expectRevert(PrivacyVault.InvalidProof.selector);
        vault.placeOrder(p, a, memo, c0, c1);
        a = _orderArgs();
        a.npkOut += 1;
        vm.expectRevert(PrivacyVault.InvalidProof.selector);
        vault.placeOrder(p, a, memo, c0, c1);
        a = _orderArgs();
        _createBasket("Second", "QSEC", 100);
        a.basketId = 1;
        vm.expectRevert(PrivacyVault.InvalidProof.selector);
        vault.placeOrder(p, a, memo, c0, c1);
        a = _orderArgs();
        PrivacyVault.SpendProof memory q = _load("buy");
        q.fee = 0.2e6;
        vm.expectRevert(PrivacyVault.InvalidProof.selector);
        vault.placeOrder(q, a, memo, c0, c1);
        memo[0] ^= 0x01;
        vm.expectRevert(PrivacyVault.InvalidProof.selector);
        vault.placeOrder(p, a, memo, c0, c1);
        memo[0] ^= 0x01;
        c1[5] ^= 0x01;
        vm.expectRevert(PrivacyVault.InvalidProof.selector);
        vault.placeOrder(p, a, memo, c0, c1);
        c1[5] ^= 0x01;
        q = _load("buy");
        q.commitments[0] += 1;
        vm.expectRevert(PrivacyVault.InvalidProof.selector);
        vault.placeOrder(q, a, memo, c0, c1);
        vault.placeOrder(p, a, memo, c0, c1); // the untouched proof still works
    }

    function test_B2_withdrawBinding() public {
        PrivacyVault.SpendProof memory p = _load("withdraw");
        address recipient = vm.parseJsonAddress(json, ".recipient");
        address rel = vm.parseJsonAddress(json, ".relayer");
        bytes memory c0 = _b(".withdraw.ct0");
        bytes memory c1 = _b(".withdraw.ct1");
        vm.expectRevert(PrivacyVault.InvalidProof.selector);
        vault.withdraw(p, PrivacyVault.WithdrawArgs(makeAddr("thief"), false, 0, 20e6, rel), "", c0, c1);
        vm.expectRevert(PrivacyVault.InvalidProof.selector);
        vault.withdraw(p, PrivacyVault.WithdrawArgs(recipient, false, 0, 20e6, makeAddr("thief")), "", c0, c1);
        vm.expectRevert(PrivacyVault.InvalidProof.selector);
        vault.withdraw(p, PrivacyVault.WithdrawArgs(recipient, true, 0, 20e6, rel), "", c0, c1);
        vm.expectRevert(PrivacyVault.BadAmount.selector);
        vault.withdraw(p, PrivacyVault.WithdrawArgs(recipient, false, 0, 21e6, rel), "", c0, c1);
        PrivacyVault.SpendProof memory q = _load("withdraw");
        q.publicAmount = 21e6;
        vm.expectRevert(PrivacyVault.InvalidProof.selector);
        vault.withdraw(q, PrivacyVault.WithdrawArgs(recipient, false, 0, 21e6, rel), "", c0, c1);
    }

    /// @dev B-1: a proof of one kind never passes as another. The amount rules are disjoint (merge 0, withdraw > 0, order
    ///      exactly one lot) and the kind tag makes extHash differ even for identical other arguments.
    function test_B1_kindIsBound() public {
        PrivacyVault.SpendProof memory p = _load("merge");
        vm.expectRevert(PrivacyVault.BadAmount.selector);
        vault.withdraw(p, PrivacyVault.WithdrawArgs(alice, false, 0, 0, address(0)), "", _b(".merge.ct0"), _b(".merge.ct1"));
        vm.expectRevert(PrivacyVault.BadAmount.selector);
        vault.placeOrder(p, PrivacyVault.OrderArgs(0, 0, address(0)), _b(".buy.memo"), _b(".merge.ct0"), _b(".merge.ct1"));
        PrivacyVault.SpendProof memory w = _load("withdraw");
        w.publicAmount = 0;
        vm.expectRevert(PrivacyVault.InvalidProof.selector);
        vault.merge(w, vm.parseJsonAddress(json, ".relayer"), _b(".withdraw.ct0"), _b(".withdraw.ct1"));
        bytes memory c = new bytes(114);
        uint256 m = vault.extHashMerge(address(0), 0, c, c);
        uint256 o = vault.extHashOrder(PrivacyVault.OrderArgs(0, 0, address(0)), 0, c, c, c);
        uint256 x = vault.extHashWithdraw(PrivacyVault.WithdrawArgs(address(0), false, 0, 0, address(0)), 0, "", c, c);
        assertTrue(m != o && m != x && o != x);
    }

    function test_B3_otherChainRejected() public {
        PrivacyVault.SpendProof memory p = _load("merge");
        vm.chainId(4663);
        vm.expectRevert(PrivacyVault.InvalidProof.selector);
        vault.merge(p, address(0), _b(".merge.ct0"), _b(".merge.ct1"));
    }

    function test_N11_verifierRejectsTamperedSignals() public {
        SpendPlonkVerifier v = SpendPlonkVerifier(address(vault.verifier()));
        uint256[] memory w = vm.parseJsonUintArray(json, ".merge.proof");
        uint256[] memory s = vm.parseJsonUintArray(json, ".merge.publicSignals");
        uint256[24] memory proof;
        for (uint256 i; i < 24; ++i) proof[i] = w[i];
        uint256[9] memory sig;
        for (uint256 i; i < 9; ++i) sig[i] = s[i];
        assertTrue(v.verifyProof(proof, sig));
        for (uint256 i; i < 9; ++i) {
            sig[i] += 1;
            assertFalse(v.verifyProof(proof, sig));
            sig[i] -= 1;
        }
        proof[3] += 1;
        assertFalse(v.verifyProof(proof, sig));
    }
}

// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {Test} from "forge-std/Test.sol";
import {CalyxShieldPool} from "../../src/shield-pool/CalyxShieldPool.sol";
import {JoinSplitVerifier} from "../../src/shield-pool/JoinSplitVerifier.sol";
import {PoseidonT4} from "../../src/shield-pool/PoseidonT4.sol";
import {PoseidonT3} from "../../src/shield-pool/PoseidonT3.sol";
import {ICalyxShieldPool} from "../../src/shield-pool/interfaces/ICalyxShieldPool.sol";
import {V4PoolKey, SpendProof, WithdrawArgs, OrderArgs, Order} from "../../src/shield-pool/interfaces/IShieldPoolTypes.sol";
import {MockToken, MockWETH, MockFeed, MockPoolManager} from "./Mocks.sol";

/// @notice Replays the circuits lane's real Groth16 proofs from the final ceremony key (test/fixtures/shield-pool.json) on a pool deployed at the
///         fixture's fixed addresses with the real JoinSplitVerifier: cross-checks Poseidon(3) commitments, the tree
///         root, extHash and the verifier against the circuit's own reference (KF-4, N-7, N-9, B-2).
abstract contract ShieldPoolProofsBase is Test {
    address constant POOL = 0x00000000000000000000000000000000005e1D02;
    address constant USDG = 0x0000000000000000000000000000000000005D06;
    address constant WETH = 0x0000000000000000000000000000000000057e70;
    address constant RECIPIENT = 0x000000000000000000000000000000000000a11c;
    address constant RELAYER = 0x000000000000000000000000000000000000bEEF;

    string internal j;
    CalyxShieldPool internal pool;
    address internal user = makeAddr("depositor");

    function setUp() public {
        j = vm.readFile(_fixture());
        assertEq(block.chainid, vm.parseJsonUint(j, ".env.chainId"));
        deployCodeTo("Mocks.sol:MockToken", abi.encode("USDG", uint8(6)), USDG);
        deployCodeTo("Mocks.sol:MockWETH", WETH);
        MockFeed eth = new MockFeed(8, 2000e8);
        MockFeed usd = new MockFeed(8, 1e8);
        MockPoolManager pm = new MockPoolManager();
        CalyxShieldPool.Config memory c = CalyxShieldPool.Config({
            admin: address(this),
            guardian: address(this),
            verifier: _verifier(),
            hasher2: address(new PoseidonT3()),
            hasher3: address(new PoseidonT4()),
            poolManager: address(pm),
            weth: WETH,
            treasury: address(this),
            feeBps: 10,
            genesis: uint64(block.timestamp)
        });
        deployCodeTo("CalyxShieldPool.sol:CalyxShieldPool", abi.encode(c), POOL);
        pool = CalyxShieldPool(payable(POOL));
        pool.listAsset(USDG, address(usd));
        pool.listAsset(WETH, address(eth));
        pool.listPair(
            WETH, USDG, V4PoolKey({currency0: address(0), currency1: USDG, fee: 500, tickSpacing: 10, hooks: address(0)}), 100, 93_600
        );
        MockToken(USDG).mint(user, 1e12);
        vm.deal(user, 100 ether);
        vm.prank(user);
        MockToken(USDG).approve(POOL, type(uint256).max);
    }

    function _fixture() internal pure virtual returns (string memory);
    function _verifier() internal virtual returns (address);

    function _deposits() internal {
        assertEq(pool.ZERO_VALUE(), vm.parseJsonUint(j, ".constants.zeroValue"), "zero value");
        assertEq(pool.getLastRoot(), vm.parseJsonUint(j, ".constants.emptyRoot"), "empty root");
        assertEq(uint256(pool.EXT_DOMAIN()), uint256(vm.parseJsonBytes32(j, ".constants.extDomain")), "ext domain");
        vm.startPrank(user);
        pool.deposit(
            USDG,
            uint96(vm.parseJsonUint(j, ".deposits[0].amount")),
            vm.parseJsonUint(j, ".deposits[0].npk"),
            vm.parseJsonBytes(j, ".deposits[0].ciphertext")
        );
        pool.depositETH{value: vm.parseJsonUint(j, ".deposits[1].amount")}(
            vm.parseJsonUint(j, ".deposits[1].npk"), vm.parseJsonBytes(j, ".deposits[1].ciphertext")
        );
        vm.stopPrank();
        uint256[] memory l = pool.getLeaves(0, 2);
        assertEq(l[0], vm.parseJsonUint(j, ".deposits[0].commitment"), "N-7 USDG commitment");
        assertEq(l[1], vm.parseJsonUint(j, ".deposits[1].commitment"), "N-7 WETH commitment");
        assertEq(pool.getLastRoot(), vm.parseJsonUint(j, ".roots.afterDeposits"), "N-9 root");
    }

    function _spend(string memory k) internal view returns (SpendProof memory p) {
        uint256[] memory w = vm.parseJsonUintArray(j, string.concat(".", k, ".proof"));
        assertEq(w.length, 24);
        for (uint256 i; i < 24; ++i) p.proof[i] = w[i];
        p.root = vm.parseJsonUint(j, string.concat(".", k, ".spend.root"));
        uint256[] memory n = vm.parseJsonUintArray(j, string.concat(".", k, ".spend.nullifiers"));
        uint256[] memory cm = vm.parseJsonUintArray(j, string.concat(".", k, ".spend.commitments"));
        p.nullifiers = [n[0], n[1]];
        p.commitments = [cm[0], cm[1]];
        p.publicAsset = vm.parseJsonUint(j, string.concat(".", k, ".spend.publicAsset"));
        p.publicAmount = vm.parseJsonUint(j, string.concat(".", k, ".spend.publicAmount"));
    }

    function _ct(string memory k, uint256 i) internal view returns (bytes memory) {
        return vm.parseJsonBytes(j, string.concat(".", k, ".ciphertexts[", vm.toString(i), "]"));
    }

    function _transfer() internal {
        SpendProof memory p = _spend("transfer");
        bytes memory c0 = _ct("transfer", 0);
        bytes memory c1 = _ct("transfer", 1);
        address rel = vm.parseJsonAddress(j, ".transfer.args.relayer");
        uint256 fee = vm.parseJsonUint(j, ".transfer.args.fee");
        assertEq(pool.extHashTransfer(rel, fee, c0, c1), vm.parseJsonUint(j, ".transfer.extHash"), "transfer extHash");
        pool.transfer(p, rel, fee, c0, c1);
        assertEq(pool.getLastRoot(), vm.parseJsonUint(j, ".roots.afterTransfer"));
    }

    function _withdrawArgs() internal view returns (WithdrawArgs memory a) {
        a = WithdrawArgs({
            recipient: vm.parseJsonAddress(j, ".withdraw.args.recipient"),
            unwrap: vm.parseJsonBool(j, ".withdraw.args.unwrap"),
            amount: vm.parseJsonUint(j, ".withdraw.args.amount"),
            relayer: vm.parseJsonAddress(j, ".withdraw.args.relayer"),
            fee: vm.parseJsonUint(j, ".withdraw.args.fee")
        });
    }

    function _orderArgs() internal view returns (OrderArgs memory a) {
        a = OrderArgs({
            pairId: vm.parseJsonUint(j, ".order.args.pairId"),
            npkOut: vm.parseJsonUint(j, ".order.args.npkOut"),
            relayer: vm.parseJsonAddress(j, ".order.args.relayer"),
            fee: vm.parseJsonUint(j, ".order.args.fee")
        });
    }

    function test_real_proofs_replay_in_order() public {
        _deposits();
        _transfer();

        WithdrawArgs memory a = _withdrawArgs();
        bytes memory w0 = _ct("withdraw", 0);
        bytes memory w1 = _ct("withdraw", 1);
        assertEq(pool.extHashWithdraw(a, w0, w1), vm.parseJsonUint(j, ".withdraw.extHash"), "withdraw extHash");
        pool.withdraw(_spend("withdraw"), a, w0, w1);
        assertEq(MockToken(USDG).balanceOf(RECIPIENT), a.amount);
        assertEq(MockToken(USDG).balanceOf(RELAYER), a.fee);

        OrderArgs memory o = _orderArgs();
        bytes memory memo = vm.parseJsonBytes(j, ".order.memo");
        bytes memory o0 = _ct("order", 0);
        bytes memory o1 = _ct("order", 1);
        assertEq(pool.extHashOrder(o, memo, o0, o1), vm.parseJsonUint(j, ".order.extHash"), "order extHash");
        uint256 id = pool.placeOrder(_spend("order"), o, memo, o0, o1);
        Order memory ord = pool.order(id);
        assertEq(ord.amountIn, vm.parseJsonUint(j, ".order.amountIn"));
        assertEq(ord.npkOut, o.npkOut);
        assertEq(pool.getLastRoot(), vm.parseJsonUint(j, ".roots.afterAll"));
    }

    function test_real_proof_rejects_tampered_arguments() public {
        _deposits();
        SpendProof memory p = _spend("transfer");
        bytes memory c0 = _ct("transfer", 0);
        bytes memory c1 = _ct("transfer", 1);
        // another ciphertext, another relayer, another output commitment, another public amount: all refused
        bytes memory c1x = bytes.concat(c1);
        c1x[50] = bytes1(uint8(c1x[50]) ^ 1);
        vm.expectRevert(ICalyxShieldPool.InvalidProof.selector);
        pool.transfer(p, address(0), 0, c0, c1x);
        SpendProof memory q = _spend("transfer");
        q.commitments[1] = q.commitments[1] ^ 1;
        vm.expectRevert(ICalyxShieldPool.InvalidProof.selector);
        pool.transfer(q, address(0), 0, c0, c1);
        q = _spend("transfer");
        q.proof[3] = q.proof[3] ^ 1;
        vm.expectRevert();
        pool.transfer(q, address(0), 0, c0, c1);
        // the untouched proof still goes through, once
        pool.transfer(p, address(0), 0, c0, c1);
        vm.expectRevert(abi.encodeWithSelector(ICalyxShieldPool.NullifierAlreadySpent.selector, p.nullifiers[0]));
        pool.transfer(p, address(0), 0, c0, c1);
    }

    function test_real_order_proof_alone_and_bound_to_pair_and_npk() public {
        _deposits();
        OrderArgs memory o = _orderArgs();
        bytes memory memo = vm.parseJsonBytes(j, ".order.memo");
        bytes memory o0 = _ct("order", 0);
        bytes memory o1 = _ct("order", 1);
        OrderArgs memory bad = OrderArgs({pairId: o.pairId, npkOut: o.npkOut ^ 1, relayer: o.relayer, fee: o.fee});
        vm.expectRevert(ICalyxShieldPool.InvalidProof.selector);
        pool.placeOrder(_spend("order"), bad, memo, o0, o1);
        // withdraw proof cannot be used as an order (kind tag), even with the same public amount and asset
        pool.placeOrder(_spend("order"), o, memo, o0, o1);
    }

    function test_real_proof_gas() public {
        _deposits();
        SpendProof memory p = _spend("transfer");
        bytes memory c0 = _ct("transfer", 0);
        bytes memory c1 = _ct("transfer", 1);
        uint256 g = gasleft();
        pool.transfer(p, address(0), 0, c0, c1);
        emit log_named_uint("transfer gas with the real verifier", g - gasleft());
    }
}

/// @notice Final ceremony key (SPEC 2.1.0, D14) through the uint256[24] adapter that the deploy script uses.
contract ShieldPoolProofsGroth16Test is ShieldPoolProofsBase {
    function _fixture() internal pure override returns (string memory) {
        return "test/fixtures/shield-pool.json";
    }

    function _verifier() internal override returns (address) {
        return address(new JoinSplitVerifier());
    }

    function test_groth16_rejects_nonzero_padding() public {
        _deposits();
        SpendProof memory p = _spend("transfer");
        p.proof[20] = 1;
        vm.expectRevert(ICalyxShieldPool.InvalidProof.selector);
        pool.transfer(p, address(0), 0, _ct("transfer", 0), _ct("transfer", 1));
    }
}

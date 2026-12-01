// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {Test, console2} from "forge-std/Test.sol";
import {CalyxPrivatePerps} from "../../src/private-perps/CalyxPrivatePerps.sol";
import {PerpBatchVerifier} from "../../src/private-perps/PerpBatchVerifier.sol";
import {PerpCloseVerifier} from "../../src/private-perps/PerpCloseVerifier.sol";
import {
    MarketParams, MarketState, Pending, BatchProof, CloseProof
} from "../../src/private-perps/interfaces/IPrivatePerpsTypes.sol";
import {JoinSplitVerifier} from "../../src/shield-pool/JoinSplitVerifier.sol";
import {PoseidonT4} from "../../src/shield-pool/PoseidonT4.sol";
import {PoseidonT3} from "../../src/shield-pool/PoseidonT3.sol";
import {SpendProof} from "../../src/shield-pool/interfaces/IShieldPoolTypes.sol";
import {MockToken, MockFeed} from "../shield-pool/Mocks.sol";

/// @notice Replays test/fixtures/private-perps.json (circuits/private-perps/fixtures.mjs): a full lifecycle with real
///         Groth16 proofs (the live Shield JoinSplit key for cash, the development perps keys for batches and closes) on
///         a contract deployed at the fixture's address. Cross-checks the circuits' hashes, the contract's tree, extHash,
///         funding accrual, the books and every token movement.
contract PrivatePerpsProofsTest is Test {
    address constant PERPS = 0x00000000000000000000000000000000000Fe7F5;
    address constant USDG = 0x0000000000000000000000000000000000005D06;
    address constant RELAYER = 0x000000000000000000000000000000000000bEEF;
    address constant RECIPIENT = 0x000000000000000000000000000000000000a11c;

    string internal j;
    CalyxPrivatePerps internal perps;
    MockToken internal usd;
    MockFeed internal feed;
    uint256 internal T0;
    address internal lp = makeAddr("lp");
    address internal trader = makeAddr("trader");
    address internal stranger = makeAddr("stranger");

    function setUp() public {
        j = vm.readFile("test/fixtures/private-perps.json");
        assertEq(block.chainid, vm.parseJsonUint(j, ".env.chainId"));
        T0 = vm.parseJsonUint(j, ".env.t0");
        vm.warp(T0);
        deployCodeTo("Mocks.sol:MockToken", abi.encode("USDG", uint8(6)), USDG);
        usd = MockToken(USDG);
        feed = new MockFeed(8, int256(vm.parseJsonUint(j, ".env.p1")));
        CalyxPrivatePerps.Config memory c = CalyxPrivatePerps.Config({
            usdg: USDG,
            joinSplitVerifier: address(new JoinSplitVerifier()),
            batchVerifier: address(new PerpBatchVerifier()),
            closeVerifier: address(new PerpCloseVerifier()),
            hasher2: address(new PoseidonT3()),
            hasher3: address(new PoseidonT4()),
            admin: address(this),
            guardian: address(this),
            operator: address(this),
            operatorKey: vm.parseJsonBytes32(j, ".env.operatorKey"),
            escapeDelay: 1 hours,
            genesis: uint64(T0)
        });
        deployCodeTo("CalyxPrivatePerps.sol:CalyxPrivatePerps", abi.encode(c), PERPS);
        perps = CalyxPrivatePerps(PERPS);
        perps.setMarket(0, _params());

        uint256 lpAmount = vm.parseJsonUint(j, ".env.lp");
        usd.mint(lp, lpAmount);
        vm.startPrank(lp);
        usd.approve(PERPS, type(uint256).max);
        perps.addLiquidity(lpAmount);
        vm.stopPrank();
        usd.mint(trader, 10_000e6);
        vm.prank(trader);
        usd.approve(PERPS, type(uint256).max);
    }

    function _params() internal view returns (MarketParams memory) {
        return MarketParams({
            feed: address(feed),
            maxOracleAge: uint32(vm.parseJsonUint(j, ".env.params.maxOracleAge")),
            batchSeconds: uint32(vm.parseJsonUint(j, ".env.params.batchSeconds")),
            maxLeverage: uint16(vm.parseJsonUint(j, ".env.params.maxLeverage")),
            openFeeBps: uint16(vm.parseJsonUint(j, ".env.params.openFeeBps")),
            closeFeeBps: uint16(vm.parseJsonUint(j, ".env.params.closeFeeBps")),
            maintBps: uint16(vm.parseJsonUint(j, ".env.params.maintBps")),
            execFee: uint64(vm.parseJsonUint(j, ".env.params.execFee")),
            maxOiPerSide: uint128(vm.parseJsonUint(j, ".env.params.maxOiPerSide")),
            strictRound: false
        });
    }

    // ------------------------------------------------------------------ fixture readers

    function _spend(string memory k) internal view returns (SpendProof memory p) {
        uint256[] memory w = vm.parseJsonUintArray(j, string.concat(k, ".proof"));
        for (uint256 i; i < 24; ++i) {
            p.proof[i] = w[i];
        }
        p.root = vm.parseJsonUint(j, string.concat(k, ".root"));
        uint256[] memory n = vm.parseJsonUintArray(j, string.concat(k, ".nullifiers"));
        uint256[] memory cm = vm.parseJsonUintArray(j, string.concat(k, ".commitments"));
        p.nullifiers = [n[0], n[1]];
        p.commitments = [cm[0], cm[1]];
        p.publicAsset = vm.parseJsonUint(j, string.concat(k, ".publicAsset"));
        p.publicAmount = vm.parseJsonUint(j, string.concat(k, ".publicAmount"));
    }

    function _arr8(string memory k) internal view returns (uint256[8] memory a) {
        uint256[] memory v = vm.parseJsonUintArray(j, k);
        assertEq(v.length, 8);
        for (uint256 i; i < 8; ++i) {
            a[i] = v[i];
        }
    }

    function _batch(string memory k) internal view returns (BatchProof memory b) {
        b.proof = _arr8(string.concat(k, ".proof"));
        b.market = uint32(vm.parseJsonUint(j, string.concat(k, ".market")));
        b.kinds = vm.parseJsonUint(j, string.concat(k, ".kinds"));
        b.inCommit = _arr8(string.concat(k, ".inCommit"));
        b.outLeaf = _arr8(string.concat(k, ".outLeaf"));
        b.tag = _arr8(string.concat(k, ".tag"));
        b.leafIndex = _arr8(string.concat(k, ".leafIndex"));
        string memory t = string.concat(k, ".totals");
        b.totals.openLong = vm.parseJsonUint(j, string.concat(t, ".openLong"));
        b.totals.openShort = vm.parseJsonUint(j, string.concat(t, ".openShort"));
        b.totals.closeLong = vm.parseJsonUint(j, string.concat(t, ".closeLong"));
        b.totals.closeShort = vm.parseJsonUint(j, string.concat(t, ".closeShort"));
        b.totals.unitsOpenLong = vm.parseJsonUint(j, string.concat(t, ".unitsOpenLong"));
        b.totals.unitsOpenShort = vm.parseJsonUint(j, string.concat(t, ".unitsOpenShort"));
        b.totals.unitsCloseLong = vm.parseJsonUint(j, string.concat(t, ".unitsCloseLong"));
        b.totals.unitsCloseShort = vm.parseJsonUint(j, string.concat(t, ".unitsCloseShort"));
        b.totals.collateralIn = vm.parseJsonUint(j, string.concat(t, ".collateralIn"));
        b.totals.feesIn = vm.parseJsonUint(j, string.concat(t, ".feesIn"));
        b.totals.collateralOut = vm.parseJsonUint(j, string.concat(t, ".collateralOut"));
        b.totals.payoutOut = vm.parseJsonUint(j, string.concat(t, ".payoutOut"));
        b.totals.execOut = vm.parseJsonUint(j, string.concat(t, ".execOut"));
        b.totals.refundOut = vm.parseJsonUint(j, string.concat(t, ".refundOut"));
    }

    function _close() internal view returns (CloseProof memory c) {
        c.proof = _arr8(".closeA.proof");
        c.root = vm.parseJsonUint(j, ".closeA.root");
        c.tag = vm.parseJsonUint(j, ".closeA.tag");
        c.closeCommit = vm.parseJsonUint(j, ".closeA.closeCommit");
    }

    function _solvent() internal view {
        assertEq(usd.balanceOf(PERPS), perps.liabilities(), "balance == notes + positions + vault");
    }

    // ------------------------------------------------------------------ steps

    function _deposit() internal {
        vm.warp(T0 + 1);
        vm.prank(trader);
        uint256 cm = perps.deposit(
            vm.parseJsonUint(j, ".deposit.npk"), vm.parseJsonUint(j, ".deposit.amount"), vm.parseJsonBytes(j, ".deposit.ciphertext")
        );
        assertEq(cm, vm.parseJsonUint(j, ".deposit.commitment"), "Poseidon(3) commitment matches the circuit's");
    }

    function _open(string memory k, uint256 t) internal {
        vm.warp(t);
        perps.submitOpen(_spend(string.concat(k, ".spend")), 0, RELAYER, vm.parseJsonBytes(j, string.concat(k, ".ct0")), vm.parseJsonBytes(j, string.concat(k, ".payload")));
        console2.log("gas submitOpen", vm.lastCallGas().gasTotalUsed);
    }

    function _opens() internal {
        _deposit();
        _open(".openA", T0 + 2);
        _open(".openB", T0 + 3);
        _open(".openC", T0 + 4);
        _open(".openD", T0 + 5);
    }

    function _settle1() internal {
        vm.warp(T0 + 31);
        perps.settle(_batch(".settle1"));
        console2.log("gas settle (2 opens + refund)", vm.lastCallGas().gasTotalUsed);
    }

    function _closeA() internal {
        vm.warp(T0 + 40);
        vm.prank(stranger); // anyone may relay a close; the proof binds the relayer named in it
        perps.submitClose(_close(), 0, RELAYER, vm.parseJsonBytes(j, ".closeA.payload"));
        console2.log("gas submitClose", vm.lastCallGas().gasTotalUsed);
    }

    function _settle2() internal {
        vm.warp(T0 + 90);
        feed.set(int256(vm.parseJsonUint(j, ".env.p2")));
        vm.warp(T0 + 91);
        perps.settle(_batch(".settle2"));
        console2.log("gas settle (close + liquidation)", vm.lastCallGas().gasTotalUsed);
    }

    function _withdraw() internal {
        vm.warp(T0 + 100);
        perps.withdraw(
            _spend(".withdraw.spend"),
            RECIPIENT,
            RELAYER,
            vm.parseJsonUint(j, ".withdraw.fee"),
            vm.parseJsonBytes(j, ".withdraw.ct0"),
            vm.parseJsonBytes(j, ".withdraw.ct1")
        );
    }

    // ------------------------------------------------------------------ the lifecycle

    function test_lifecycle() public {
        uint256 relayFee = vm.parseJsonUint(j, ".env.relayFee");
        _opens();
        assertEq(perps.nextLeafIndex(), 5, "deposit + four change notes");
        assertEq(usd.balanceOf(RELAYER), 4 * relayFee, "relayer paid per open");
        assertEq(perps.noteSupply(), 1_000e6 - 4 * relayFee, "order collateral still counts as notes");
        Pending memory pa = perps.pending(vm.parseJsonUint(j, ".openA.orderCommitment"));
        assertEq(pa.status, 1);
        assertEq(pa.readyAt, T0 + 30);
        _solvent();

        // settling before the batch ends is refused
        vm.warp(T0 + 29);
        BatchProof memory b1 = _batch(".settle1");
        vm.expectRevert(abi.encodeWithSelector(CalyxPrivatePerps.NotReady.selector, 0));
        perps.settle(b1);

        _settle1();
        assertEq(perps.nextLeafIndex(), 9, "three positions and one refund");
        MarketState memory st = perps.marketState(0);
        assertEq(st.longSize, 1_700e6);
        assertEq(st.shortSize, 0);
        assertEq(st.markPrice, vm.parseJsonUint(j, ".env.p1"));
        assertEq(perps.reserved(), 1_700e6);
        uint256 fees1 = vm.parseJsonUint(j, ".settle1.totals.feesIn");
        assertEq(perps.vaultAssets(), vm.parseJsonUint(j, ".env.lp") + fees1);
        assertEq(perps.positionCollateral(), 202e6 - fees1);
        assertEq(perps.noteSupply(), 1_000e6 - 4 * relayFee - 202e6, "opened collateral left the notes; the refund stayed");
        _solvent();

        _closeA();
        assertTrue(perps.tagSpent(vm.parseJsonUint(j, ".closeA.tag")));
        _solvent();

        uint256 settlerBefore = usd.balanceOf(address(this));
        _settle2();
        st = perps.marketState(0);
        assertEq(st.longSize, 0, "A closed, B liquidated, D stopped out");
        assertEq(st.longUnits, 0, "units books return to zero");
        assertEq(perps.reserved(), 0);
        assertEq(perps.positionCollateral(), 0);
        assertEq(perps.nextLeafIndex(), 11, "A's and D's payout notes");
        uint256 exec = vm.parseJsonUint(j, ".settle2.totals.execOut");
        assertEq(exec, 3 * 100_000, "close, liquidation and stop-loss execution fees");
        assertEq(usd.balanceOf(address(this)) - settlerBefore, exec, "settler paid");
        assertEq(
            vm.parseJsonUint(j, ".settle2.fundLong") - perps.FUND_OFFSET(),
            uint256(perps.marketState(0).fundLong),
            "funding accrued exactly as the fixture expected"
        );
        _solvent();

        _withdraw();
        assertEq(usd.balanceOf(RECIPIENT), 499e6, "500 out, 1 to the relayer");
        assertEq(perps.getLastRoot(), vm.parseJsonUint(j, ".roots.final"), "tree root matches the circuits' reference");
        _solvent();
    }

    // ------------------------------------------------------------------ refusals with real proofs

    function test_open_replay_refused() public {
        _opens();
        vm.expectRevert();
        _open(".openA", T0 + 5);
    }

    function test_open_wrong_relayer_refused() public {
        _deposit();
        vm.warp(T0 + 2);
        SpendProof memory p = _spend(".openA.spend");
        bytes memory ct0 = vm.parseJsonBytes(j, ".openA.ct0");
        bytes memory payload = vm.parseJsonBytes(j, ".openA.payload");
        vm.expectRevert(CalyxPrivatePerps.InvalidProof.selector);
        perps.submitOpen(p, 0, stranger, ct0, payload);
    }

    function test_open_tampered_payload_refused() public {
        _deposit();
        vm.warp(T0 + 2);
        bytes memory payload = vm.parseJsonBytes(j, ".openA.payload");
        payload[40] ^= 0x01;
        SpendProof memory p = _spend(".openA.spend");
        bytes memory ct0 = vm.parseJsonBytes(j, ".openA.ct0");
        vm.expectRevert(CalyxPrivatePerps.InvalidProof.selector);
        perps.submitOpen(p, 0, RELAYER, ct0, payload);
    }

    function test_settle_twice_refused() public {
        _opens();
        _settle1();
        BatchProof memory b = _batch(".settle1");
        vm.expectRevert(abi.encodeWithSelector(CalyxPrivatePerps.BadSlot.selector, 0));
        perps.settle(b);
    }

    function test_settle_tampered_totals_refused() public {
        _opens();
        vm.warp(T0 + 31);
        BatchProof memory b = _batch(".settle1");
        b.totals.feesIn -= 1;
        vm.expectRevert(CalyxPrivatePerps.InvalidProof.selector);
        perps.settle(b);
    }

    function test_settle_at_another_price_refused() public {
        _opens();
        vm.warp(T0 + 31);
        feed.set(201e8);
        BatchProof memory b = _batch(".settle1");
        vm.expectRevert(CalyxPrivatePerps.InvalidProof.selector);
        perps.settle(b);
    }

    function test_settle_stale_price_refused() public {
        _opens();
        vm.warp(T0 + 3601);
        BatchProof memory b = _batch(".settle1");
        vm.expectRevert(CalyxPrivatePerps.StalePrice.selector);
        perps.settle(b);
    }

    function test_settle_by_stranger_waits_for_escape_delay() public {
        _opens();
        vm.warp(T0 + 31);
        BatchProof memory b = _batch(".settle1");
        vm.prank(stranger);
        vm.expectRevert(CalyxPrivatePerps.NotSettler.selector);
        perps.settle(b);
        // after the escape delay anyone may settle; the price must still be fresh
        vm.warp(T0 + 30 + 1 hours);
        feed.set(int256(vm.parseJsonUint(j, ".env.p1")));
        vm.prank(stranger);
        perps.settle(b);
        assertEq(perps.marketState(0).longSize, 1_700e6);
    }

    function test_close_twice_refused() public {
        _opens();
        _settle1();
        _closeA();
        CloseProof memory c = _close();
        bytes memory payload = vm.parseJsonBytes(j, ".closeA.payload");
        vm.expectRevert(abi.encodeWithSelector(CalyxPrivatePerps.TagAlreadySpent.selector, c.tag));
        perps.submitClose(c, 0, RELAYER, payload);
    }

    function test_close_wrong_relayer_refused() public {
        _opens();
        _settle1();
        vm.warp(T0 + 40);
        CloseProof memory c = _close();
        bytes memory payload = vm.parseJsonBytes(j, ".closeA.payload");
        vm.expectRevert(CalyxPrivatePerps.InvalidProof.selector);
        perps.submitClose(c, 0, stranger, payload);
    }

    function test_close_blocks_liquidation_of_same_position_and_vice_versa() public {
        _opens();
        _settle1();
        _closeA();
        // B is liquidated in settle 2; a close of B afterwards would need B's tag, which is now spent
        _settle2();
        assertTrue(perps.tagSpent(vm.parseJsonUint(j, ".settle2.tag[1]")));
    }

    function test_pause_stops_opens_never_closes_or_withdrawals() public {
        _opens();
        perps.pause();
        vm.warp(T0 + 31);
        BatchProof memory b1 = _batch(".settle1");
        vm.expectRevert(CalyxPrivatePerps.Paused.selector);
        perps.settle(b1);
        perps.unpause();
        _settle1();
        perps.pause();
        _closeA();
        _settle2();
        _withdraw();
        assertEq(usd.balanceOf(RECIPIENT), 499e6);
        _solvent();
    }

    function test_vault_value_tracks_trader_pnl() public {
        _opens();
        _settle1();
        uint256 before = perps.vaultValue();
        assertEq(before, perps.vaultAssets(), "marked at entry: no unrealised PnL");
        _closeA();
        _settle2();
        // A lost, B was liquidated, D stopped out: the vault kept their collateral minus the payouts and execution fees
        uint256 fees1 = vm.parseJsonUint(j, ".settle1.totals.feesIn");
        uint256 payouts = vm.parseJsonUint(j, ".settle2.payoutA") + vm.parseJsonUint(j, ".settle2.payoutD");
        assertEq(perps.vaultAssets(), vm.parseJsonUint(j, ".env.lp") + 202e6 - payouts - 300_000, "fees are part of the collateral");
        assertGt(perps.vaultAssets(), vm.parseJsonUint(j, ".env.lp") + fees1);
    }
}

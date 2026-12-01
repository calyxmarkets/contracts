// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {Test} from "forge-std/Test.sol";
import {StdInvariant} from "forge-std/StdInvariant.sol";
import {CalyxPrivatePerps} from "../../src/private-perps/CalyxPrivatePerps.sol";
import {
    MarketParams, MarketState, Pending, BatchTotals, BatchProof, CloseProof
} from "../../src/private-perps/interfaces/IPrivatePerpsTypes.sol";
import {PoseidonT4} from "../../src/shield-pool/PoseidonT4.sol";
import {PoseidonT3} from "../../src/shield-pool/PoseidonT3.sol";
import {SpendProof} from "../../src/shield-pool/interfaces/IShieldPoolTypes.sol";
import {MockToken, MockFeed} from "../shield-pool/Mocks.sol";

/// @notice Accepts or rejects every proof, as told. Lets the books, the access rules and the bounds be tested on their
///         own; PrivatePerpsProofs.t.sol covers the real verifiers.
contract SwitchVerifier {
    bool public ok = true;

    function set(bool v) external {
        ok = v;
    }

    function verifyProof(uint256[24] calldata, uint256[8] calldata) external view returns (bool) {
        return ok;
    }

    function verify(uint256[8] calldata, uint256[57] calldata) external view returns (bool) {
        return ok;
    }

    function verify(uint256[8] calldata, uint256[5] calldata) external view returns (bool) {
        return ok;
    }
}

abstract contract PerpsBase is Test {
    CalyxPrivatePerps internal perps;
    MockToken internal usd;
    MockFeed internal feed;
    SwitchVerifier internal v;
    address internal op = makeAddr("operator");
    address internal guardian = makeAddr("guardian");
    address internal lp = makeAddr("lp");
    address internal trader = makeAddr("trader");
    address internal relayer = makeAddr("relayer");
    uint256 internal T0;
    uint256 internal nonce = 1;

    function _deploy() internal {
        T0 = 1_800_000_000;
        vm.warp(T0);
        usd = new MockToken("USDG", 6);
        feed = new MockFeed(8, 200e8);
        v = new SwitchVerifier();
        perps = new CalyxPrivatePerps(
            CalyxPrivatePerps.Config({
                usdg: address(usd),
                joinSplitVerifier: address(v),
                batchVerifier: address(v),
                closeVerifier: address(v),
                hasher2: address(new PoseidonT3()),
                hasher3: address(new PoseidonT4()),
                admin: address(this),
                guardian: guardian,
                operator: op,
                operatorKey: bytes32(uint256(1)),
                escapeDelay: 1 hours,
                genesis: uint64(T0)
            })
        );
        perps.setMarket(0, params());
        usd.mint(lp, 1_000_000e6);
        vm.prank(lp);
        usd.approve(address(perps), type(uint256).max);
        usd.mint(trader, 1_000_000e6);
        vm.prank(trader);
        usd.approve(address(perps), type(uint256).max);
    }

    function params() internal view returns (MarketParams memory) {
        return MarketParams({
            feed: address(feed),
            maxOracleAge: 1 hours,
            batchSeconds: 30,
            maxLeverage: 20,
            openFeeBps: 6,
            closeFeeBps: 6,
            maintBps: 100,
            execFee: 100_000,
            maxOiPerSide: 1_000_000e6,
            strictRound: false
        });
    }

    function _ct() internal pure returns (bytes memory) {
        return new bytes(114);
    }

    function _spendProof(uint256 publicAmount) internal returns (SpendProof memory p) {
        p.root = perps.getLastRoot();
        p.nullifiers = [nonce++, nonce++];
        p.commitments = [nonce++, nonce++];
        p.publicAsset = uint256(uint160(address(usd)));
        p.publicAmount = publicAmount;
    }

    function _deposit(uint256 amount) internal {
        vm.prank(trader);
        perps.deposit(nonce++, amount, _ct());
    }

    /// @return order commitment
    function _open(uint256 fee) internal returns (uint256) {
        SpendProof memory p = _spendProof(fee);
        perps.submitOpen(p, 0, relayer, _ct(), new bytes(318));
        return p.commitments[1];
    }

    function _close() internal returns (uint256 commitment) {
        CloseProof memory c;
        c.root = perps.getLastRoot();
        c.tag = nonce++;
        c.closeCommit = nonce++;
        perps.submitClose(c, 0, relayer, new bytes(382));
        return c.closeCommit;
    }

    function _batch(uint8[8] memory kinds, uint256[8] memory inCommit) internal returns (BatchProof memory b) {
        b.market = 0;
        for (uint256 i; i < 8; ++i) {
            b.kinds |= uint256(kinds[i]) << (3 * i);
            b.inCommit[i] = inCommit[i];
            if (kinds[i] == 1 || kinds[i] == 2 || kinds[i] == 4 || kinds[i] == 5) b.outLeaf[i] = nonce++;
        }
    }

    function _one(uint8 kind, uint256 commitment) internal returns (BatchProof memory) {
        uint8[8] memory k;
        uint256[8] memory c;
        k[0] = kind;
        c[0] = commitment;
        return _batch(k, c);
    }
}

contract PrivatePerpsUnitTest is PerpsBase {
    function setUp() public {
        _deploy();
    }

    // ------------------------------------------------------------------ constructor and admin

    function test_constructor_rejects_bad_config() public {
        CalyxPrivatePerps.Config memory c = CalyxPrivatePerps.Config({
            usdg: address(usd),
            joinSplitVerifier: address(v),
            batchVerifier: address(v),
            closeVerifier: address(v),
            hasher2: address(1),
            hasher3: address(1),
            admin: address(this),
            guardian: address(0),
            operator: op,
            operatorKey: bytes32(uint256(1)),
            escapeDelay: 5 minutes, // below the 10 minute floor
            genesis: uint64(T0)
        });
        vm.expectRevert(CalyxPrivatePerps.BadParams.selector);
        new CalyxPrivatePerps(c);
        c.escapeDelay = 1 hours;
        c.operatorKey = bytes32(0);
        vm.expectRevert(CalyxPrivatePerps.BadParams.selector);
        new CalyxPrivatePerps(c);
    }

    function test_setMarket_bounds() public {
        MarketParams memory p = params();
        p.maxLeverage = 101;
        vm.expectRevert(CalyxPrivatePerps.BadParams.selector);
        perps.setMarket(1, p);
        p = params();
        p.openFeeBps = 51;
        vm.expectRevert(CalyxPrivatePerps.BadParams.selector);
        perps.setMarket(1, p);
        p = params();
        p.maintBps = 9;
        vm.expectRevert(CalyxPrivatePerps.BadParams.selector);
        perps.setMarket(1, p);
        p = params();
        p.execFee = 5e6 + 1;
        vm.expectRevert(CalyxPrivatePerps.BadParams.selector);
        perps.setMarket(1, p);
        p = params();
        p.maxLeverage = 100;
        p.maintBps = 90; // 90 + 6 + 6 >= 10000 / 100
        vm.expectRevert(CalyxPrivatePerps.BadParams.selector);
        perps.setMarket(1, p);
        p = params();
        vm.expectRevert(CalyxPrivatePerps.UnknownMarket.selector);
        perps.setMarket(5, p);
        perps.setMarket(1, p);
        assertEq(perps.marketCount(), 2);
    }

    function test_only_admin() public {
        vm.startPrank(trader);
        vm.expectRevert(CalyxPrivatePerps.NotAdmin.selector);
        perps.setMarket(1, params());
        vm.expectRevert(CalyxPrivatePerps.NotAdmin.selector);
        perps.setOperator(trader, bytes32(uint256(2)));
        vm.expectRevert(CalyxPrivatePerps.NotAdmin.selector);
        perps.unpause();
        vm.expectRevert(CalyxPrivatePerps.NotGuardian.selector);
        perps.pause();
        vm.stopPrank();
    }

    function test_two_step_admin() public {
        perps.proposeAdmin(trader);
        assertEq(perps.admin(), address(this));
        vm.prank(lp);
        vm.expectRevert(CalyxPrivatePerps.NotAdmin.selector);
        perps.acceptAdmin();
        vm.prank(trader);
        perps.acceptAdmin();
        assertEq(perps.admin(), trader);
    }

    // ------------------------------------------------------------------ notes

    function test_deposit_bounds_and_books() public {
        uint256 field = perps.FIELD();
        vm.startPrank(trader);
        vm.expectRevert(CalyxPrivatePerps.BadAmount.selector);
        perps.deposit(1, 0, _ct());
        vm.expectRevert(CalyxPrivatePerps.BadAmount.selector);
        perps.deposit(1, 1 << 64, _ct());
        vm.expectRevert(CalyxPrivatePerps.BadField.selector);
        perps.deposit(field, 1, _ct());
        vm.expectRevert(CalyxPrivatePerps.BadCiphertext.selector);
        perps.deposit(1, 1, new bytes(10));
        perps.deposit(1, 100e6, _ct());
        vm.stopPrank();
        assertEq(perps.noteSupply(), 100e6);
        assertEq(perps.nextLeafIndex(), 1);
    }

    function test_spend_checks() public {
        _deposit(100e6);
        SpendProof memory p = _spendProof(0);
        p.publicAsset = 1;
        vm.expectRevert(CalyxPrivatePerps.BadField.selector);
        perps.transfer(p, relayer, _ct(), _ct());
        p = _spendProof(0);
        p.nullifiers[1] = p.nullifiers[0];
        vm.expectRevert(CalyxPrivatePerps.DuplicateNullifier.selector);
        perps.transfer(p, relayer, _ct(), _ct());
        p = _spendProof(0);
        p.root = 12345;
        vm.expectRevert(CalyxPrivatePerps.UnknownRoot.selector);
        perps.transfer(p, relayer, _ct(), _ct());
        p = _spendProof(0);
        v.set(false);
        vm.expectRevert(CalyxPrivatePerps.InvalidProof.selector);
        perps.transfer(p, relayer, _ct(), _ct());
        v.set(true);
        perps.transfer(p, relayer, _ct(), _ct());
        vm.expectRevert(abi.encodeWithSelector(CalyxPrivatePerps.NullifierAlreadySpent.selector, p.nullifiers[0]));
        perps.transfer(p, relayer, _ct(), _ct());
    }

    function test_withdraw_more_than_notes_refused() public {
        _deposit(100e6);
        SpendProof memory p = _spendProof(100e6 + 1);
        vm.expectRevert(CalyxPrivatePerps.Accounting.selector);
        perps.withdraw(p, trader, relayer, 0, _ct(), _ct());
    }

    // ------------------------------------------------------------------ orders and settlement rules

    function test_open_registers_in_current_batch() public {
        _deposit(100e6);
        vm.warp(T0 + 45);
        uint256 c = _open(1e5);
        Pending memory pd = perps.pending(c);
        assertEq(pd.kind, 1);
        assertEq(pd.readyAt, T0 + 60);
        assertEq(usd.balanceOf(relayer), 1e5);
        // the same order commitment cannot be registered twice
        SpendProof memory p = _spendProof(0);
        p.commitments[1] = c;
        vm.expectRevert(abi.encodeWithSelector(CalyxPrivatePerps.CommitmentExists.selector, c));
        perps.submitOpen(p, 0, relayer, _ct(), new bytes(318));
    }

    function test_open_payload_length_and_market() public {
        _deposit(100e6);
        SpendProof memory p = _spendProof(0);
        vm.expectRevert(CalyxPrivatePerps.BadCiphertext.selector);
        perps.submitOpen(p, 0, relayer, _ct(), new bytes(317));
        vm.expectRevert(CalyxPrivatePerps.UnknownMarket.selector);
        perps.submitOpen(p, 7, relayer, _ct(), new bytes(318));
    }

    function test_settle_kind_rules() public {
        _deposit(100e6);
        uint256 order = _open(0);
        vm.warp(T0 + 31);
        // an open order cannot be settled as a close
        BatchProof memory b = _one(2, order);
        vm.prank(op);
        vm.expectRevert(abi.encodeWithSelector(CalyxPrivatePerps.BadSlot.selector, 0));
        perps.settle(b);
        // kind 6 does not exist
        b = _one(6, order);
        vm.prank(op);
        vm.expectRevert(abi.encodeWithSelector(CalyxPrivatePerps.BadSlot.selector, 0));
        perps.settle(b);
        // kinds beyond 8 slots
        b = _one(1, order);
        b.kinds |= 1 << 24;
        vm.prank(op);
        vm.expectRevert(CalyxPrivatePerps.BadField.selector);
        perps.settle(b);
        // unknown commitment
        b = _one(1, 999);
        vm.prank(op);
        vm.expectRevert(abi.encodeWithSelector(CalyxPrivatePerps.BadSlot.selector, 0));
        perps.settle(b);
    }

    function test_liquidation_needs_the_leaf_at_its_index() public {
        _deposit(100e6); // leaf 0 is a cash note
        BatchProof memory b = _one(3, 12345);
        b.leafIndex[0] = 0;
        b.tag[0] = 77;
        vm.expectRevert(abi.encodeWithSelector(CalyxPrivatePerps.BadSlot.selector, 0));
        perps.settle(b);
        b.leafIndex[0] = 9;
        vm.expectRevert(abi.encodeWithSelector(CalyxPrivatePerps.BadSlot.selector, 0));
        perps.settle(b);
    }

    function test_strict_round_waits_for_a_new_price() public {
        MarketParams memory p = params();
        p.strictRound = true;
        perps.setMarket(0, p);
        _deposit(100e6);
        uint256 order = _open(0);
        vm.warp(T0 + 31);
        BatchProof memory b = _one(4, order); // a refund needs no new price
        vm.prank(op);
        perps.settle(b);
        uint256 order2 = _open(0);
        vm.warp(T0 + 61);
        b = _one(1, order2);
        b.totals.collateralIn = 0;
        vm.prank(op);
        vm.expectRevert(abi.encodeWithSelector(CalyxPrivatePerps.NotReady.selector, 0));
        perps.settle(b);
        feed.set(201e8);
        vm.prank(op);
        perps.settle(b);
    }

    function test_close_request_rules() public {
        CloseProof memory c;
        c.root = perps.getLastRoot();
        c.tag = 5;
        c.closeCommit = 6;
        vm.expectRevert(CalyxPrivatePerps.BadCiphertext.selector);
        perps.submitClose(c, 0, relayer, new bytes(381));
        c.root = 1;
        vm.expectRevert(CalyxPrivatePerps.UnknownRoot.selector);
        perps.submitClose(c, 0, relayer, new bytes(382));
        c.root = perps.getLastRoot();
        perps.submitClose(c, 0, relayer, new bytes(382));
        assertTrue(perps.tagSpent(5));
        c.closeCommit = 7;
        vm.expectRevert(abi.encodeWithSelector(CalyxPrivatePerps.TagAlreadySpent.selector, 5));
        perps.submitClose(c, 0, relayer, new bytes(382));
    }

    // ------------------------------------------------------------------ books

    function _openSized(uint256 collateral, uint256 size, bool long) internal returns (BatchProof memory b) {
        _deposit(collateral);
        uint256 order = _open(0);
        vm.warp(block.timestamp + 31);
        b = _one(1, order);
        b.totals.collateralIn = collateral;
        b.totals.feesIn = size * 6 / 10_000;
        if (long) {
            b.totals.openLong = size;
            b.totals.unitsOpenLong = size * 1e18 / 200e8;
        } else {
            b.totals.openShort = size;
            b.totals.unitsOpenShort = size * 1e18 / 200e8;
        }
    }

    function test_open_needs_vault_liquidity_for_the_full_size() public {
        vm.prank(lp);
        perps.addLiquidity(1_000e6);
        BatchProof memory b = _openSized(100e6, 1_500e6, true);
        vm.prank(op);
        vm.expectRevert(CalyxPrivatePerps.InsufficientLiquidity.selector);
        perps.settle(b);
        vm.prank(lp);
        perps.addLiquidity(1_000e6);
        vm.prank(op);
        perps.settle(b);
        assertEq(perps.reserved(), 1_500e6);
        // LPs cannot pull what positions reserve
        uint256 shares = perps.sharesOf(lp);
        vm.prank(lp);
        vm.expectRevert(CalyxPrivatePerps.InsufficientLiquidity.selector);
        perps.removeLiquidity(shares);
    }

    function test_open_interest_cap() public {
        MarketParams memory p = params();
        p.maxOiPerSide = 1_000e6;
        perps.setMarket(0, p);
        vm.prank(lp);
        perps.addLiquidity(100_000e6);
        BatchProof memory b = _openSized(100e6, 1_000e6 + 1, true);
        vm.prank(op);
        vm.expectRevert(CalyxPrivatePerps.OpenInterestCap.selector);
        perps.settle(b);
    }

    function test_books_reject_impossible_totals() public {
        vm.prank(lp);
        perps.addLiquidity(10_000e6);
        BatchProof memory b = _openSized(100e6, 500e6, true);
        b.totals.collateralIn = 1_000_000e6; // more than every note
        vm.prank(op);
        vm.expectRevert(CalyxPrivatePerps.Accounting.selector);
        perps.settle(b);
        b = _one(0, 0);
        b.totals.closeLong = 1; // nothing is open
        vm.prank(op);
        vm.expectRevert(CalyxPrivatePerps.Accounting.selector);
        perps.settle(b);
        b = _one(0, 0);
        b.totals.payoutOut = 20_000e6; // more than the vault holds
        vm.prank(op);
        vm.expectRevert(CalyxPrivatePerps.InsufficientLiquidity.selector);
        perps.settle(b);
    }

    function test_funding_accrues_with_skew_and_vault() public {
        vm.prank(lp);
        perps.addLiquidity(10_000e6);
        BatchProof memory b = _openSized(1_000e6, 5_000e6, true);
        vm.prank(op);
        perps.settle(b);
        int256 rate = perps.fundingRate(0);
        assertEq(rate, int256(5_000e6) * int256(perps.FUNDING_K()) / int256(perps.vaultAssets()));
        uint256 t = block.timestamp;
        vm.warp(t + 1 days);
        (uint256 fl, uint256 fs) = perps.fundingIndices(0);
        assertEq(int256(fl) - int256(perps.FUND_OFFSET()), rate * 1 days);
        assertEq(int256(perps.FUND_OFFSET()) - int256(fs), rate * 1 days);
        // an empty batch accrues and stores it
        feed.set(200e8);
        BatchProof memory e = _one(0, 0);
        perps.settle(e);
        assertEq(perps.marketState(0).fundLong, rate * 1 days);
    }

    function test_funding_time_lets_a_proof_land_later() public {
        vm.prank(lp);
        perps.addLiquidity(10_000e6);
        BatchProof memory b = _openSized(1_000e6, 5_000e6, true);
        vm.prank(op);
        perps.settle(b);
        uint64 t = uint64(block.timestamp + 100);
        vm.warp(t);
        (uint256 fl,) = perps.fundingIndicesAt(0, t);
        // the proof is made at t and lands 30 s later: the contract accrues to t, not to the landing time
        vm.warp(t + 30);
        feed.set(200e8);
        BatchProof memory e = _one(0, 0);
        e.fundingTime = t;
        perps.settle(e);
        assertEq(uint256(int256(perps.FUND_OFFSET()) + perps.marketState(0).fundLong), fl);
        assertEq(perps.marketState(0).lastFunding, t);
        // older than the last accrual, in the future, or beyond the lag: refused
        e.fundingTime = t - 1;
        vm.expectRevert(CalyxPrivatePerps.BadFundingTime.selector);
        perps.settle(e);
        e.fundingTime = uint64(block.timestamp + 1);
        vm.expectRevert(CalyxPrivatePerps.BadFundingTime.selector);
        perps.settle(e);
        vm.warp(block.timestamp + 11 minutes);
        feed.set(200e8);
        e.fundingTime = t;
        vm.expectRevert(CalyxPrivatePerps.BadFundingTime.selector);
        perps.settle(e);
    }

    function test_round_choice_is_limited_to_the_grace_window() public {
        uint80 first = feed.roundId();
        vm.warp(block.timestamp + 10);
        feed.set(210e8);
        BatchProof memory e = _one(0, 0);
        e.roundId = first; // superseded 0 s ago: allowed
        perps.settle(e);
        assertEq(perps.marketState(0).markPrice, 200e8);
        vm.warp(block.timestamp + 2 minutes + 1);
        vm.expectRevert(CalyxPrivatePerps.BadRound.selector);
        perps.settle(e);
        e.roundId = first + 5; // does not exist yet
        vm.expectRevert(CalyxPrivatePerps.BadRound.selector);
        perps.settle(e);
        e.roundId = 0;
        perps.settle(e);
        assertEq(perps.marketState(0).markPrice, 210e8);
    }

    function test_lp_shares_follow_vault_value() public {
        vm.prank(lp);
        uint256 s1 = perps.addLiquidity(1_000e6);
        assertGt(s1, 0);
        // a trader loss realised into the vault raises the share value
        BatchProof memory b = _openSized(100e6, 500e6, true);
        vm.prank(op);
        perps.settle(b);
        uint256 v0 = perps.lpValueOf(lp);
        assertApproxEqAbs(v0, 1_000e6 + 300_000, 2, "open fee belongs to LPs");
        vm.prank(trader);
        perps.addLiquidity(1_000e6);
        assertApproxEqAbs(perps.lpValueOf(trader), 1_000e6, 2, "a new LP pays the current value");
    }

    function test_settler_is_paid_execution_fees() public {
        vm.prank(lp);
        perps.addLiquidity(10_000e6);
        BatchProof memory b = _one(0, 0);
        b.totals.execOut = 300_000;
        address keeper = makeAddr("keeper");
        vm.prank(keeper);
        perps.settle(b);
        assertEq(usd.balanceOf(keeper), 300_000);
        assertEq(perps.vaultAssets(), 10_000e6 - 300_000);
    }

    function test_pause_blocks_deposits_opens_and_new_liquidity_only() public {
        vm.prank(guardian);
        perps.pause();
        vm.prank(trader);
        vm.expectRevert(CalyxPrivatePerps.Paused.selector);
        perps.deposit(1, 1, _ct());
        SpendProof memory p = _spendProof(0);
        vm.expectRevert(CalyxPrivatePerps.Paused.selector);
        perps.submitOpen(p, 0, relayer, _ct(), new bytes(318));
        vm.prank(lp);
        vm.expectRevert(CalyxPrivatePerps.Paused.selector);
        perps.addLiquidity(1);
        // closes are never paused
        _close();
    }
}

/// @notice Random sequences of every public action, with proofs switched on: whatever the totals a (possibly wrong)
///         proof carries, the contract's books always equal its token balance, because every total moves value from one
///         book to another or out to the address it pays.
contract PerpsHandler is Test {
    CalyxPrivatePerps internal perps;
    MockToken internal usd;
    MockFeed internal feed;
    address internal lp;
    address internal trader;
    address internal op;
    uint256 internal nonce = 1_000_000;
    uint256[] internal orders;

    constructor(CalyxPrivatePerps p, MockToken u, MockFeed f, address lp_, address trader_, address op_) {
        perps = p;
        usd = u;
        feed = f;
        lp = lp_;
        trader = trader_;
        op = op_;
    }

    function deposit(uint256 amount) external {
        amount = bound(amount, 1, 10_000e6);
        vm.prank(trader);
        perps.deposit(nonce++, amount, new bytes(114));
    }

    function addLiquidity(uint256 amount) external {
        amount = bound(amount, 1e6, 100_000e6);
        vm.prank(lp);
        try perps.addLiquidity(amount) {} catch {}
    }

    function removeLiquidity(uint256 shares) external {
        uint256 have = perps.sharesOf(lp);
        if (have == 0) return;
        shares = bound(shares, 1, have);
        vm.prank(lp);
        try perps.removeLiquidity(shares) {} catch {}
    }

    function open(uint256 fee) external {
        fee = bound(fee, 0, perps.noteSupply() < 1e6 ? perps.noteSupply() : 1e6);
        SpendProof memory p;
        p.root = perps.getLastRoot();
        p.nullifiers = [nonce++, nonce++];
        p.commitments = [nonce++, nonce++];
        p.publicAsset = uint256(uint160(address(usd)));
        p.publicAmount = fee;
        try perps.submitOpen(p, 0, address(0xbeef), new bytes(114), new bytes(318)) {
            orders.push(p.commitments[1]);
        } catch {}
    }

    function withdraw(uint256 amount) external {
        uint256 ns = perps.noteSupply();
        if (ns == 0) return;
        amount = bound(amount, 1, ns);
        SpendProof memory p;
        p.root = perps.getLastRoot();
        p.nullifiers = [nonce++, nonce++];
        p.commitments = [nonce++, nonce++];
        p.publicAsset = uint256(uint160(address(usd)));
        p.publicAmount = amount;
        perps.withdraw(p, trader, address(0xbeef), amount / 100, new bytes(114), new bytes(114));
    }

    function settle(uint256 seed, uint256 a, uint256 b, uint256 c, uint256 d) external {
        vm.warp(block.timestamp + 31);
        vm.roll(block.number + 1);
        feed.set(int256(bound(seed, 150e8, 250e8)));
        BatchProof memory bp;
        bp.market = 0;
        if (orders.length > 0 && seed % 2 == 0) {
            bp.kinds = seed % 3 == 0 ? 4 : 1;
            bp.inCommit[0] = orders[orders.length - 1];
            bp.outLeaf[0] = nonce++;
            orders.pop();
        }
        bp.totals.collateralIn = bound(a, 0, 10_000e6);
        bp.totals.feesIn = bound(b, 0, bp.totals.collateralIn);
        bp.totals.openLong = bound(c, 0, 10_000e6);
        bp.totals.collateralOut = bound(d, 0, perps.positionCollateral() + bp.totals.collateralIn - bp.totals.feesIn);
        bp.totals.payoutOut = bound(a ^ b, 0, 20_000e6);
        bp.totals.execOut = bound(c ^ d, 0, 1e6);
        bp.totals.closeLong = bound(seed, 0, perps.marketState(0).longSize + bp.totals.openLong);
        vm.prank(op);
        try perps.settle(bp) {} catch {}
    }
}

contract PrivatePerpsInvariantTest is StdInvariant, PerpsBase {
    PerpsHandler internal h;

    function setUp() public {
        _deploy();
        h = new PerpsHandler(perps, usd, feed, lp, trader, op);
        targetContract(address(h));
    }

    function invariant_books_equal_balance() public view {
        assertEq(usd.balanceOf(address(perps)), perps.liabilities());
    }

    function invariant_reserved_is_open_interest() public view {
        MarketState memory s = perps.marketState(0);
        assertEq(perps.reserved(), uint256(s.longSize) + s.shortSize);
    }
}

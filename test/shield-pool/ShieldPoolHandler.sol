// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {Test} from "forge-std/Test.sol";
import {CalyxShieldPool} from "../../src/shield-pool/CalyxShieldPool.sol";
import {
    SpendProof, WithdrawArgs, OrderArgs, Batch, BatchStatus, Order
} from "../../src/shield-pool/interfaces/IShieldPoolTypes.sol";
import {MockToken, MockWETH, MockVerifier, MockFeed, MockPoolManager} from "./Mocks.sol";

/// @notice Bounded actions on a CalyxShieldPool with a ghost ledger of unspent notes, escrow and owed claims per asset.
///         The mock verifier accepts exactly the public signals the handler builds, and the handler only builds
///         signals an honest JoinSplit could prove (inputs it owns, outputs that sum to inputs minus publicAmount), so
///         the ghost notes mirror the circuit's rules N-4..N-6.
contract ShieldPoolHandler is Test {
    uint256 internal constant FIELD = 0x30644E72E131A029B85045B68181585D2833E84879B9709143E1F593F0000001;

    CalyxShieldPool public pool;
    MockVerifier internal verifier;
    MockPoolManager internal pm;
    MockToken internal usdg;
    MockWETH internal weth;
    MockFeed internal ethFeed;
    MockFeed internal usdgFeed;
    address internal guardian;
    address internal admin;

    address[2] internal assets;
    mapping(address => uint256[]) internal notes; // unspent ghost note amounts per asset
    uint256 internal nonce = 1;

    uint256[] public orderIds;
    mapping(uint256 => bool) public ghostClaimed;
    mapping(bytes32 => uint8) public ghostStatus; // keccak(pairId, batchId) -> 0 open, 1 settled, 2 failed
    uint64[] internal touchedBatches;
    mapping(uint64 => bool) internal batchSeen;

    uint256 public spentNullifierSample;

    // counters for the deep run
    uint256 public nDeposit;
    uint256 public nTransfer;
    uint256 public nWithdraw;
    uint256 public nOrder;
    uint256 public nSettled;
    uint256 public nFailed;
    uint256 public nClaim;
    uint256 public nPartial; // claims that got an output and a refund (partial fill)
    uint256 public nReplayRejected;
    uint256 public nTransitionViolation;

    constructor(
        CalyxShieldPool pool_,
        MockVerifier v,
        MockPoolManager pm_,
        MockToken usdg_,
        MockWETH weth_,
        MockFeed ethFeed_,
        MockFeed usdgFeed_,
        address admin_,
        address guardian_
    ) {
        pool = pool_;
        verifier = v;
        pm = pm_;
        usdg = usdg_;
        weth = weth_;
        ethFeed = ethFeed_;
        usdgFeed = usdgFeed_;
        admin = admin_;
        guardian = guardian_;
        assets = [address(usdg_), address(weth_)];
        usdg.approve(address(pool), type(uint256).max);
        vm.deal(address(this), 1e30);
        usdg.mint(address(this), 1e30);
    }

    receive() external payable {}

    // ------------------------------------------------------------------ helpers

    function _fresh() internal returns (uint256) {
        return uint256(keccak256(abi.encode("h", nonce++))) % FIELD;
    }

    function _ct() internal returns (bytes memory c) {
        c = new bytes(114);
        c[113] = bytes1(uint8(nonce++));
    }

    function _asset(uint256 seed) internal view returns (address) {
        return assets[seed % 2];
    }

    /// @dev Takes up to two ghost notes of `a` (removing them) and returns their sum.
    function _take(address a, uint256 seed) internal returns (uint256 sum) {
        uint256[] storage ns = notes[a];
        for (uint256 k; k < 2 && ns.length != 0; ++k) {
            uint256 i = uint256(keccak256(abi.encode(seed, k))) % ns.length;
            sum += ns[i];
            ns[i] = ns[ns.length - 1];
            ns.pop();
        }
    }

    function _proof(address a, uint256 publicAmount, bool hideAsset) internal returns (SpendProof memory p) {
        p.root = pool.getLastRoot();
        p.nullifiers = [_fresh(), _fresh()];
        p.commitments = [_fresh(), _fresh()];
        p.publicAsset = hideAsset ? 0 : uint160(a);
        p.publicAmount = publicAmount;
    }

    function _allow(SpendProof memory p, uint256 ext) internal {
        verifier.allow([p.root, p.nullifiers[0], p.nullifiers[1], p.commitments[0], p.commitments[1], p.publicAsset, p.publicAmount, ext]);
    }

    function _addOutputs(address a, uint256 total, uint256 split) internal {
        uint256 o0 = total == 0 ? 0 : split % (total + 1);
        notes[a].push(o0);
        notes[a].push(total - o0);
    }

    // ------------------------------------------------------------------ actions

    function deposit(uint256 seed, uint256 amount) public {
        if (pool.paused()) return;
        address a = _asset(seed);
        amount = bound(amount, 1, a == address(weth) ? 50 ether : 100_000e6);
        if (a == address(weth)) pool.depositETH{value: amount}(_fresh(), _ct());
        else pool.deposit(a, uint96(amount), _fresh(), _ct());
        notes[a].push(amount);
        nDeposit++;
    }

    function transfer(uint256 seed, uint256 fee, uint256 split) public {
        address a = _asset(seed);
        uint256 sum = _take(a, seed);
        fee = sum == 0 ? 0 : bound(fee, 0, sum / 100);
        address rel = fee == 0 ? address(0) : address(0xfee);
        SpendProof memory p = _proof(a, fee, fee == 0);
        bytes memory c0 = _ct();
        bytes memory c1 = _ct();
        _allow(p, pool.extHashTransfer(rel, fee, c0, c1));
        pool.transfer(p, rel, fee, c0, c1);
        _addOutputs(a, sum - fee, split);
        spentNullifierSample = p.nullifiers[0];
        nTransfer++;
    }

    function withdraw(uint256 seed, uint256 amount, uint256 fee, bool unwrap) public {
        address a = _asset(seed);
        uint256 sum = _take(a, seed);
        if (sum < 2) {
            if (sum != 0) notes[a].push(sum);
            return;
        }
        fee = bound(fee, 0, sum / 100);
        amount = bound(amount, 1, sum - fee);
        address rel = fee == 0 ? address(0) : address(0xfee);
        WithdrawArgs memory w =
            WithdrawArgs({recipient: address(0xbabe), unwrap: unwrap && a == address(weth), amount: amount, relayer: rel, fee: fee});
        SpendProof memory p = _proof(a, amount + fee, false);
        bytes memory c0 = _ct();
        bytes memory c1 = _ct();
        _allow(p, pool.extHashWithdraw(w, c0, c1));
        pool.withdraw(p, w, c0, c1);
        _addOutputs(a, sum - amount - fee, seed);
        nWithdraw++;
    }

    function placeOrder(uint256 seed, uint256 amount, uint256 fee) public {
        if (pool.paused()) return;
        address a = _asset(seed);
        uint256 sum = _take(a, seed);
        if (sum < 2) {
            if (sum != 0) notes[a].push(sum);
            return;
        }
        fee = bound(fee, 0, sum / 200);
        amount = bound(amount, 1, sum - fee);
        address rel = fee == 0 ? address(0) : address(0xfee);
        OrderArgs memory o = OrderArgs({pairId: 0, npkOut: _fresh(), relayer: rel, fee: fee});
        SpendProof memory p = _proof(a, amount + fee, false);
        bytes memory memo = _ct();
        bytes memory c0 = _ct();
        bytes memory c1 = _ct();
        _allow(p, pool.extHashOrder(o, memo, c0, c1));
        uint256 id = pool.placeOrder(p, o, memo, c0, c1);
        orderIds.push(id);
        uint64 bid = pool.order(id).batchId;
        if (!batchSeen[bid]) {
            batchSeen[bid] = true;
            touchedBatches.push(bid);
        }
        _addOutputs(a, sum - amount - fee, seed);
        nOrder++;
    }

    function warp(uint256 secs) public {
        vm.warp(block.timestamp + bound(secs, 1, 900));
        // both feeds publish a new round now (same answers), as live feeds do on their heartbeat
        ethFeed.set(ethFeed.answer());
        usdgFeed.set(usdgFeed.answer());
    }

    function settle(uint256 seed) public {
        if (touchedBatches.length == 0) return;
        uint64 bid = touchedBatches[seed % touchedBatches.length];
        bytes32 k = keccak256(abi.encode(uint256(0), bid));
        Batch memory b = pool.batch(0, bid);
        if (b.status != BatchStatus.Open || block.timestamp < pool.batchEnd(bid)) return;
        if (ghostStatus[k] != 0) nTransitionViolation++;
        BatchStatus s = pool.settle(0, bid);
        ghostStatus[k] = s == BatchStatus.Settled ? 1 : 2;
        if (s == BatchStatus.Settled) nSettled++;
        else nFailed++;
    }

    function claim(uint256 seed, uint256 count) public {
        uint256 n = orderIds.length;
        if (n == 0) return;
        count = bound(count, 1, 5);
        uint256[] memory ids = new uint256[](count);
        uint256 m;
        for (uint256 k; k < n && m < count; ++k) {
            uint256 id = orderIds[(seed + k) % n];
            if (ghostClaimed[id]) continue;
            Order memory o = pool.order(id);
            if (pool.batch(o.pairId, o.batchId).status == BatchStatus.Open) continue;
            bool dup;
            for (uint256 j; j < m; ++j) if (ids[j] == id) dup = true;
            if (dup) continue;
            ids[m++] = id;
        }
        if (m == 0) return;
        assembly {
            mstore(ids, m)
        }
        address[] memory tok = new address[](m);
        uint256[] memory amt = new uint256[](m);
        address[] memory rtok = new address[](m);
        uint256[] memory ramt = new uint256[](m);
        for (uint256 j; j < m; ++j) {
            (tok[j], amt[j], rtok[j], ramt[j]) = pool.claimable(ids[j]);
        }
        pool.claim(ids);
        for (uint256 j; j < m; ++j) {
            ghostClaimed[ids[j]] = true;
            if (tok[j] != address(0)) notes[tok[j]].push(amt[j]);
            if (ramt[j] != 0) notes[rtok[j]].push(ramt[j]);
            if (ramt[j] != 0 && tok[j] != address(0)) nPartial++;
        }
        nClaim += m;
    }

    function moveDex(uint256 bps) public {
        bps = bound(bps, 9_880, 10_120); // up to 1.2 % either way: some batches exceed the 1 % bound and fail
        pm.setPrice(uint256(2000e6) * bps / 10_000, 1e18);
    }

    function moveOracle(uint256 bps) public {
        bps = bound(bps, 9_500, 10_500);
        ethFeed.set(int256(uint256(2000e8) * bps / 10_000));
    }

    function stale() public {
        ethFeed.setUpdatedAt(block.timestamp > 100_000 ? block.timestamp - 100_000 : 0);
    }

    function poolCapacity(uint256 c) public {
        pm.setCapacity(c % 3 == 0 ? type(uint256).max : bound(c, 0, 20 ether));
    }

    function poolMode(uint256 m) public {
        pm.setMode(uint8(bound(m, 0, 4) == 4 ? 0 : bound(m, 0, 3)));
    }

    function togglePause(bool on) public {
        if (on) {
            vm.prank(guardian);
            pool.pause();
        } else {
            vm.prank(admin);
            pool.unpause();
        }
    }

    /// @dev N-1: a spent nullifier is always refused.
    function replay() public {
        if (spentNullifierSample == 0) return;
        SpendProof memory p = _proof(address(usdg), 0, true);
        p.nullifiers[0] = spentNullifierSample;
        bytes memory c0 = _ct();
        bytes memory c1 = _ct();
        _allow(p, pool.extHashTransfer(address(0), 0, c0, c1));
        try pool.transfer(p, address(0), 0, c0, c1) {
            revert("replay accepted");
        } catch {
            nReplayRejected++;
        }
    }

    // ------------------------------------------------------------------ ghost views

    /// @notice Value the pool owes in `a`: unspent ghost notes, escrow of open batches, unclaimed final orders.
    function owed(address a) public view returns (uint256 total) {
        uint256[] storage ns = notes[a];
        for (uint256 i; i < ns.length; ++i) total += ns[i];
        for (uint256 i; i < orderIds.length; ++i) {
            uint256 id = orderIds[i];
            if (ghostClaimed[id]) continue;
            Order memory o = pool.order(id);
            Batch memory b = pool.batch(o.pairId, o.batchId);
            if (b.status == BatchStatus.Open) {
                if ((o.dir == 0 ? address(weth) : address(usdg)) == a) total += o.amountIn;
            } else {
                (address t, uint256 amt, address rt, uint256 ra) = pool.claimable(id);
                if (t == a) total += amt;
                if (rt == a) total += ra;
            }
        }
    }

    function batches() external view returns (uint64[] memory) {
        return touchedBatches;
    }

    function orders() external view returns (uint256[] memory) {
        return orderIds;
    }
}

// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {Test} from "forge-std/Test.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {PrivacyVault} from "../../src/privacy-baskets/PrivacyVault.sol";
import {PrivacyBasket} from "../../src/privacy-baskets/PrivacyBasket.sol";
import {PrivacyBasketFactory} from "../../src/privacy-baskets/PrivacyBasketFactory.sol";
import {CalyxFeeSink} from "../../src/privacy-baskets/CalyxFeeSink.sol";
import {PoseidonT4} from "../../src/privacy-baskets/PoseidonT4.sol";
import {PoseidonT3} from "../../src/shield-pool/PoseidonT3.sol";
import {Route} from "../../src/privacy-baskets/interfaces/IPrivacyBaskets.sol";
import {PBVerifier} from "./PBMocks.sol";

/// @notice O-8 on a Robinhood Chain 4663 fork: real USDG, real AAPL and NVDA tokens, real Chainlink feeds and real LI.FI
///         routes fetched at test time (ffi). A buy-heavy batch and a sell-heavy batch settle within the bound, and the
///         basket covers every unit afterwards. Proofs are mocked here; RealProof.t.sol and the phase-3 end-to-end run use
///         real ones.
/// Run: ROBINHOOD_MAINNET_RPC=<rpc> forge test --match-path test/privacy-baskets/PrivacyBasketsFork.t.sol --ffi -vv
contract PrivacyBasketsForkTest is Test {
    address constant USDG = 0x5fc5360D0400a0Fd4f2af552ADD042D716F1d168;
    address constant LIFI = 0xB477751B76CF82d00a686A1232f5fCD772414Af3;
    address constant CALYX = 0x71d85b295653d9C3e7dd2Fc26f26F2c3dB51B2fc;
    address constant AAPL = 0xaF3D76f1834A1d425780943C99Ea8A608f8a93f9;
    address constant NVDA = 0xd0601CE157Db5bdC3162BbaC2a2C8aF5320D9EEC;
    address constant FEED_AAPL = 0x6B22A786bAa607d76728168703a39Ea9C99f2cD0;
    address constant FEED_NVDA = 0x379EC4f7C378F34a1B47E4F3cbeBCbAC3E8E9F15;
    address constant FEED_USDG = 0x61B7e5650328764B076A108EFF5fa7282a1B9aD2;
    uint256 constant FIELD = 21888242871839275222246405745257275088548364400416034343698204186575808495617;
    uint256 constant BUY_LOT = 25e6;
    uint256 constant SELL_LOT = 0.25e18;

    PrivacyVault vault;
    PrivacyBasket basket;
    PBVerifier verifier;
    address relayer = makeAddr("relayer");
    bool live;
    uint256 n;

    function setUp() public {
        string memory rpc = vm.envOr("ROBINHOOD_MAINNET_RPC", string(""));
        if (bytes(rpc).length == 0) return;
        vm.createSelectFork(rpc);
        live = true;
        verifier = new PBVerifier();
        PoseidonT3 h2 = new PoseidonT3();
        PoseidonT4 h3 = new PoseidonT4();
        CalyxFeeSink sink = new CalyxFeeSink(USDG, CALYX, LIFI, makeAddr("treasury"), address(0), false, 0, 0);
        address vaultAddr = vm.computeCreateAddress(address(this), vm.getNonce(address(this)) + 1);
        PrivacyBasketFactory factory = new PrivacyBasketFactory(vaultAddr, FEED_USDG, 1 days + 1 hours);
        vault = _deployVault(address(h2), address(h3), address(factory), address(sink));
        assertEq(address(vault), vaultAddr);
        address[] memory toks = new address[](2);
        toks[0] = AAPL;
        toks[1] = NVDA;
        // one unit = about $100: $50 of each at the feed price
        uint256[] memory q = new uint256[](2);
        q[0] = 50e8 * 1e18 / _price(FEED_AAPL);
        q[1] = 50e8 * 1e18 / _price(FEED_NVDA);
        PrivacyBasket.FeedConfig[] memory f = new PrivacyBasket.FeedConfig[](2);
        f[0] = PrivacyBasket.FeedConfig(FEED_AAPL, 1 days + 1 hours);
        f[1] = PrivacyBasket.FeedConfig(FEED_NVDA, 1 days + 1 hours);
        (, address b) = factory.create("Fork Tech", "QFORK", toks, q, f, 100);
        basket = PrivacyBasket(b);
        deal(USDG, address(this), 10_000e6);
        IERC20(USDG).approve(address(vault), type(uint256).max);
        vault.deposit(1, 2_000e6, new bytes(114));
    }

    function _deployVault(address h2, address h3, address factory, address sink) internal returns (PrivacyVault) {
        PrivacyVault.Params memory pr;
        pr.usdg = USDG;
        pr.verifier = address(verifier);
        pr.hasher2 = h2;
        pr.hasher3 = h3;
        pr.factory = factory;
        pr.feeSink = sink;
        pr.lifi = LIFI;
        pr.admin = address(this);
        pr.guardian = address(this);
        pr.feeBps = 10;
        pr.buyLot = BUY_LOT;
        pr.sellLot = SELL_LOT;
        pr.batchWindow = 600;
        pr.minOrders = 5;
        pr.maxWait = 1 days;
        pr.swapGas = 8_000_000;
        return new PrivacyVault(pr);
    }

    function _price(address feed) internal view returns (uint256 p) {
        (, int256 a,,,) = _read(feed);
        p = uint256(a);
    }

    function _read(address feed) internal view returns (uint80, int256, uint256, uint256, uint80) {
        (bool ok, bytes memory ret) = feed.staticcall(abi.encodeWithSignature("latestRoundData()"));
        require(ok, "feed");
        return abi.decode(ret, (uint80, int256, uint256, uint256, uint80));
    }

    function _quote(address from, address to, uint256 amount) internal returns (bytes memory data) {
        string[] memory cmd = new string[](6);
        cmd[0] = "node";
        cmd[1] = "script/privacy-baskets/lifi-quote.mjs";
        cmd[2] = vm.toString(from);
        cmd[3] = vm.toString(to);
        cmd[4] = vm.toString(amount);
        cmd[5] = vm.toString(address(basket));
        data = abi.decode(vm.ffi(cmd), (bytes));
    }

    function _order(bool sell) internal {
        PrivacyVault.SpendProof memory p;
        p.root = vault.lastRoot();
        p.nullifiers = [uint256(keccak256(abi.encode(n++))) % FIELD, uint256(keccak256(abi.encode(n++))) % FIELD];
        p.commitments = [uint256(keccak256(abi.encode(n++))) % FIELD, uint256(keccak256(abi.encode(n++))) % FIELD];
        p.publicAsset = sell ? uint160(address(basket)) : uint160(USDG);
        p.publicAmount = sell ? SELL_LOT : BUY_LOT;
        p.fee = 0.05e6;
        vm.prank(relayer);
        vault.placeOrder(p, PrivacyVault.OrderArgs(0, n++, relayer), new bytes(114), new bytes(114), new bytes(114));
    }

    function _assertCovered() internal view {
        uint256[] memory req = basket.required(basket.totalUnits());
        assertGe(IERC20(AAPL).balanceOf(address(basket)), req[0], "AAPL cover");
        assertGe(IERC20(NVDA).balanceOf(address(basket)), req[1], "NVDA cover");
        assertEq(IERC20(USDG).balanceOf(address(basket)), 0, "basket USDG");
    }

    function test_fork_O8_buyThenSellThroughLifi() public {
        if (!live) return;
        // batch 0: 8 buys
        for (uint256 i; i < 8; ++i) _order(false);
        vm.warp(block.timestamp + 600);
        uint256 R = 8 * (BUY_LOT - vault.buyLotFee());
        Route[] memory r = new Route[](2);
        r[0] = Route(USDG, R / 2, _quote(USDG, AAPL, R / 2));
        r[1] = Route(USDG, R - R / 2, _quote(USDG, NVDA, R - R / 2));
        vault.settle{gas: 12_000_000}(0, r);
        PrivacyVault.Batch memory b0 = vault.batch(0, 0);
        emit log_named_uint("batch 0 status (1 settled)", uint8(b0.status));
        emit log_named_uint("unit price (USDG base units)", b0.price);
        emit log_named_uint("units per buy (1e18)", b0.unitsPerBuy);
        assertEq(uint8(b0.status), uint8(PrivacyVault.Status.Settled), "buy batch");
        _assertCovered();
        assertGt(basket.totalUnits(), 0);
        _sellBatch();
    }

    function _sellBatch() internal {
        uint256 units = basket.totalUnits();
        // batch 1: 6 sells + 1 buy -> sell-heavy remainder
        for (uint256 i; i < 6; ++i) _order(true);
        _order(false);
        vm.warp(block.timestamp + 600);
        uint256 P = basket.unitPrice();
        uint256 matched = (BUY_LOT - vault.buyLotFee()) * 1e18 / P;
        uint256 E = 6 * SELL_LOT - matched;
        vault.settle{gas: 12_000_000}(0, _sellRoutes(E));
        PrivacyVault.Batch memory b1 = vault.batch(0, 1);
        emit log_named_uint("batch 1 status (1 settled)", uint8(b1.status));
        emit log_named_uint("USDG per sell", b1.usdgPerSell);
        assertEq(uint8(b1.status), uint8(PrivacyVault.Status.Settled), "sell batch");
        assertEq(basket.totalUnits(), units - E);
        _assertCovered();
        vault.claim(_ids(15));
        assertEq(vault.owedUsdg(), 0);
        assertEq(vault.owedUnits(0), 0);
        // A-1 on real balances: the vault holds the deposit minus what left
        assertGe(IERC20(USDG).balanceOf(address(vault)), vault.feesOwed());
    }

    function _sellRoutes(uint256 E) internal returns (Route[] memory s) {
        PrivacyBasket.Component[] memory c = basket.components();
        uint256 a = c[0].qty * E / 1e18;
        uint256 v = c[1].qty * E / 1e18;
        s = new Route[](2);
        s[0] = Route(AAPL, a, _quote(AAPL, USDG, a));
        s[1] = Route(NVDA, v, _quote(NVDA, USDG, v));
    }

    function _ids(uint256 k) internal pure returns (uint256[] memory a) {
        a = new uint256[](k);
        for (uint256 i; i < k; ++i) a[i] = i;
    }
}

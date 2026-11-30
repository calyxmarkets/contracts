// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {Test} from "forge-std/Test.sol";
import {PrivacyVault} from "../../src/privacy-baskets/PrivacyVault.sol";
import {PrivacyBasket} from "../../src/privacy-baskets/PrivacyBasket.sol";
import {PrivacyBasketFactory} from "../../src/privacy-baskets/PrivacyBasketFactory.sol";
import {CalyxFeeSink} from "../../src/privacy-baskets/CalyxFeeSink.sol";
import {PoseidonT4} from "../../src/privacy-baskets/PoseidonT4.sol";
import {PoseidonT3} from "../../src/shield-pool/PoseidonT3.sol";
import {Route} from "../../src/privacy-baskets/interfaces/IPrivacyBaskets.sol";
import {PBToken, PBAggregator, PBVerifier, PBLifi, lifiData} from "./PBMocks.sol";

/// @dev Shared setup: USDG mock at the real USDG address (the circuit fixes it), vault at a fixed address (the real
///      proof fixture binds it), one basket of two components worth 100 USDG per unit.
abstract contract PBBase is Test {
    address constant USDG_ADDR = 0x5fc5360D0400a0Fd4f2af552ADD042D716F1d168;
    address constant VAULT_ADDR = 0x00000000000000000000000000000000b45e7001;
    uint256 constant FIELD = 21888242871839275222246405745257275088548364400416034343698204186575808495617;
    uint256 constant BUY_LOT = 25e6;
    uint256 constant SELL_LOT = 0.25e18;
    uint256 constant FEE_BPS = 10;
    uint256 constant WINDOW = 600;
    uint256 constant MIN_ORDERS = 5;
    uint256 constant MAX_WAIT = 1 days;
    uint256 constant SWAP_GAS = 4_000_000;

    address admin = makeAddr("admin");
    address guardian = makeAddr("guardian");
    address treasury = makeAddr("treasury");
    address relayer = makeAddr("relayer");
    address alice = makeAddr("alice");
    address settler = makeAddr("settler");

    PBToken usdg;
    PBToken tokA; // 18 decimals, $200
    PBToken tokB; // 6 decimals, $50
    PBAggregator feedU;
    PBAggregator feedA;
    PBAggregator feedB;
    PBLifi lifi;
    PBVerifier mockVerifier;
    PrivacyVault vault;
    PrivacyBasketFactory factory;
    PrivacyBasket basket;
    CalyxFeeSink sink;
    PoseidonT3 h2;
    PoseidonT4 h3;

    uint256 nonce; // unique nullifiers and commitments in mock-proof tests

    function _verifier() internal virtual returns (address) {
        mockVerifier = new PBVerifier();
        return address(mockVerifier);
    }

    function setUp() public virtual {
        vm.warp(1_700_000_000);
        deployCodeTo("PBMocks.sol:PBToken", abi.encode("USDG", uint8(6)), USDG_ADDR);
        usdg = PBToken(USDG_ADDR);
        tokA = new PBToken("AAA", 18);
        tokB = new PBToken("BBB", 6);
        feedU = new PBAggregator(8, 1e8);
        feedA = new PBAggregator(8, 200e8);
        feedB = new PBAggregator(8, 50e8);
        lifi = new PBLifi();
        h2 = new PoseidonT3();
        h3 = new PoseidonT4();
        PBToken calyx = new PBToken("CALYX", 18);
        sink = new CalyxFeeSink(address(usdg), address(calyx), address(lifi), treasury, address(0), false, 0, 0);
        factory = new PrivacyBasketFactory(VAULT_ADDR, address(feedU), 1 days + 1 hours);
        PrivacyVault.Params memory p = PrivacyVault.Params({
            usdg: address(usdg),
            verifier: _verifier(),
            hasher2: address(h2),
            hasher3: address(h3),
            factory: address(factory),
            feeSink: address(sink),
            lifi: address(lifi),
            admin: admin,
            guardian: guardian,
            feeBps: FEE_BPS,
            buyLot: BUY_LOT,
            sellLot: SELL_LOT,
            batchWindow: WINDOW,
            minOrders: MIN_ORDERS,
            maxWait: MAX_WAIT,
            swapGas: SWAP_GAS
        });
        deployCodeTo("PrivacyVault.sol:PrivacyVault", abi.encode(p), VAULT_ADDR);
        vault = PrivacyVault(VAULT_ADDR);
        basket = _createBasket("Test Two", "QTWO", 100);
    }

    function _createBasket(string memory name, string memory sym, uint256 slip) internal returns (PrivacyBasket) {
        address[] memory toks = new address[](2);
        toks[0] = address(tokA);
        toks[1] = address(tokB);
        uint256[] memory q = new uint256[](2);
        q[0] = 0.25e18; // $50 of A
        q[1] = 1e6; // $50 of B
        PrivacyBasket.FeedConfig[] memory f = new PrivacyBasket.FeedConfig[](2);
        f[0] = PrivacyBasket.FeedConfig(address(feedA), 1 days + 1 hours);
        f[1] = PrivacyBasket.FeedConfig(address(feedB), 1 days + 1 hours);
        vm.prank(admin);
        (, address b) = factory.create(name, sym, toks, q, f, slip);
        return PrivacyBasket(b);
    }

    // ------------------------------------------------------------------ helpers

    /// @dev via_ir may reuse one block.timestamp read across a test, so time moves only through this helper.
    function _skip(uint256 dt) internal {
        vm.warp(vm.getBlockTimestamp() + dt);
    }

    function ct() internal pure returns (bytes memory) {
        return new bytes(114);
    }

    function _deposit(address from, uint256 amount) internal returns (uint256 leaf) {
        usdg.mint(from, amount);
        vm.startPrank(from);
        usdg.approve(address(vault), amount);
        leaf = vault.deposit(uint256(keccak256(abi.encode("npk", nonce++))) % FIELD, amount, ct());
        vm.stopPrank();
    }

    function _proof(uint256 asset, uint256 amount, uint256 fee) internal returns (PrivacyVault.SpendProof memory p) {
        p.root = vault.lastRoot();
        p.nullifiers[0] = uint256(keccak256(abi.encode("n", nonce++))) % FIELD;
        p.nullifiers[1] = uint256(keccak256(abi.encode("n", nonce++))) % FIELD;
        p.commitments[0] = uint256(keccak256(abi.encode("c", nonce++))) % FIELD;
        p.commitments[1] = uint256(keccak256(abi.encode("c", nonce++))) % FIELD;
        p.publicAsset = asset;
        p.publicAmount = amount;
        p.fee = fee;
    }

    function _buy(uint256 basketId, uint256 fee) internal returns (uint256 id) {
        PrivacyVault.SpendProof memory p = _proof(uint160(USDG_ADDR), BUY_LOT, fee);
        vm.prank(relayer);
        id = vault.placeOrder(p, PrivacyVault.OrderArgs(basketId, nonce++, relayer), ct(), ct(), ct());
    }

    function _sell(uint256 basketId, uint256 fee) internal returns (uint256 id) {
        PrivacyVault.SpendProof memory p = _proof(uint160(vault.basketOf(basketId)), SELL_LOT, fee);
        vm.prank(relayer);
        id = vault.placeOrder(p, PrivacyVault.OrderArgs(basketId, nonce++, relayer), ct(), ct(), ct());
    }

    /// @dev Routes that buy `usdgIn` worth of components at oracle price times `rateBps`/10000, split evenly by value.
    function _buyRoutes(PrivacyBasket b, uint256 usdgIn, uint256 rateBps) internal view returns (Route[] memory r) {
        r = new Route[](2);
        uint256 half = usdgIn / 2;
        // A: $200 per 1e18; half USDG (6 dec) -> half * 1e12 / 200 * rate
        uint256 outA = (half * 1e12 / 200) * rateBps / 10_000;
        uint256 outB = (half / 50) * rateBps / 10_000;
        r[0] = Route(address(usdg), half, lifiData(address(usdg), half, address(tokA), outA, address(b)));
        r[1] = Route(address(usdg), usdgIn - half, lifiData(address(usdg), usdgIn - half, address(tokB), outB, address(b)));
    }

    /// @dev Routes that sell the components of `units` at oracle value times `rateBps`/10000.
    function _sellRoutes(PrivacyBasket b, uint256 units, uint256 rateBps) internal view returns (Route[] memory r) {
        r = new Route[](2);
        uint256 a = 0.25e18 * units / 1e18;
        uint256 bb = 1e6 * units / 1e18;
        uint256 usdA = (a * 200 / 1e12) * rateBps / 10_000;
        uint256 usdB = (bb * 50) * rateBps / 10_000;
        r[0] = Route(address(tokA), a, lifiData(address(tokA), a, address(usdg), usdA, address(b)));
        r[1] = Route(address(tokB), bb, lifiData(address(tokB), bb, address(usdg), usdB, address(b)));
    }

    function _settle(uint256 basketId, Route[] memory r) internal {
        vm.prank(settler);
        vault.settle{gas: 10_000_000}(basketId, r);
    }

    function _status(uint256 basketId, uint256 batchId) internal view returns (PrivacyVault.Status) {
        return vault.batch(basketId, batchId).status;
    }

    function _ids(uint256 from, uint256 n) internal pure returns (uint256[] memory a) {
        a = new uint256[](n);
        for (uint256 i; i < n; ++i) a[i] = from + i;
    }
}

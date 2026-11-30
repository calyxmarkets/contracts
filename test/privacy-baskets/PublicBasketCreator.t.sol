// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {PBBase} from "./PBBase.sol";
import {PBToken, PBAggregator} from "./PBMocks.sol";
import {PrivacyVault} from "../../src/privacy-baskets/PrivacyVault.sol";
import {PrivacyBasket} from "../../src/privacy-baskets/PrivacyBasket.sol";
import {PrivacyBasketFactory} from "../../src/privacy-baskets/PrivacyBasketFactory.sol";
import {PublicBasketCreator} from "../../src/privacy-baskets/PublicBasketCreator.sol";

/// @dev D25: anyone creates a basket from owner-listed tokens; the creator contract is the vault admin.
contract PublicBasketCreatorTest is PBBase {
    PublicBasketCreator creator;
    address owner = makeAddr("owner");
    address bob = makeAddr("bob");
    uint32 constant AGE = 1 days + 1 hours;

    function setUp() public override {
        super.setUp();
        creator = new PublicBasketCreator(address(factory), owner, treasury, 10e6);
        vm.prank(admin);
        vault.setAdmin(address(creator));
        vm.startPrank(owner);
        creator.list(address(tokA), address(feedA), AGE);
        creator.list(address(tokB), address(feedB), AGE);
        vm.stopPrank();
        usdg.mint(bob, 100e6);
        vm.prank(bob);
        usdg.approve(address(creator), type(uint256).max);
    }

    function _toks() internal view returns (address[] memory t) {
        t = new address[](2);
        t[0] = address(tokA);
        t[1] = address(tokB);
    }

    function _w(uint256 a, uint256 b) internal pure returns (uint256[] memory w) {
        w = new uint256[](2);
        w[0] = a;
        w[1] = b;
    }

    function test_anyoneCreates_registersInVault_feeToTreasury() public {
        uint256 before = vault.basketCount();
        vm.prank(bob);
        (uint256 id, address b) = creator.create("Bob Mix", "BMIX", _toks(), _w(60, 40));
        assertEq(id, before);
        assertEq(vault.basketCount(), before + 1);
        assertEq(vault.basketOf(id), b);
        assertEq(usdg.balanceOf(treasury), 10e6);
        assertEq(usdg.balanceOf(bob), 90e6);
        PrivacyBasket pb = PrivacyBasket(b);
        assertEq(pb.slipBps(), 100);
        assertEq(pb.vault(), address(vault));
        // $60 of A at $200 (18 dec) = 0.3e18; $40 of B at $50 (6 dec) = 0.8e6
        assertEq(pb.component(0).token, address(tokA));
        assertEq(pb.component(0).qty, 0.3e18);
        assertEq(pb.component(1).token, address(tokB));
        assertEq(pb.component(1).qty, 0.8e6);
    }

    function test_ownerCreatesFree() public {
        vm.prank(owner);
        creator.create("Owner Mix", "OMIX", _toks(), _w(50, 50));
        assertEq(usdg.balanceOf(treasury), 0);
    }

    function test_rejectsUnlistedToken_fakeFeedCannotBeUsed() public {
        PBToken fake = new PBToken("FAKE", 18);
        address[] memory t = _toks();
        t[1] = address(fake);
        vm.prank(bob);
        vm.expectRevert(abi.encodeWithSelector(PublicBasketCreator.NotListed.selector, address(fake)));
        creator.create("Bad", "BAD", t, _w(50, 50));
    }

    function test_rejectsBadWeightsAndText() public {
        vm.startPrank(bob);
        vm.expectRevert(PublicBasketCreator.BadParams.selector);
        creator.create("Mix", "MIX", _toks(), _w(60, 30)); // sum 90
        vm.expectRevert(PublicBasketCreator.BadParams.selector);
        creator.create("Mix", "MIX", _toks(), _w(96, 4)); // below MIN_WEIGHT
        vm.expectRevert(PublicBasketCreator.BadParams.selector);
        creator.create("Mix", "mix", _toks(), _w(50, 50)); // lowercase symbol
        vm.expectRevert(PublicBasketCreator.BadParams.selector);
        creator.create("M", "MIX", _toks(), _w(50, 50)); // name too short
        vm.expectRevert(PublicBasketCreator.BadParams.selector);
        creator.create(string(abi.encodePacked("Mi", bytes1(0x0a), "x")), "MIX", _toks(), _w(50, 50)); // control char
        vm.expectRevert(PublicBasketCreator.BadParams.selector);
        creator.create("Mix", "MIX", new address[](0), new uint256[](0));
        vm.stopPrank();
    }

    function test_rejectsDuplicateToken() public {
        address[] memory t = _toks();
        t[1] = address(tokA);
        vm.prank(bob);
        vm.expectRevert(PrivacyBasket.BadRecipe.selector);
        creator.create("Dup", "DUP", t, _w(50, 50));
    }

    function test_staleFeedReverts() public {
        feedA.set(200e8, block.timestamp);
        _skip(AGE + 1);
        feedB.set(50e8, block.timestamp);
        vm.prank(bob);
        vm.expectRevert(abi.encodeWithSelector(PublicBasketCreator.StaleFeed.selector, address(feedA)));
        creator.create("Mix", "MIX", _toks(), _w(50, 50));
    }

    function test_noFeeApprovalReverts_nothingCreated() public {
        address carol = makeAddr("carol");
        uint256 before = vault.basketCount();
        vm.prank(carol);
        vm.expectRevert();
        creator.create("Mix", "MIX", _toks(), _w(50, 50));
        assertEq(vault.basketCount(), before);
    }

    function test_closedOnlyOwner() public {
        vm.prank(owner);
        creator.setOpen(false);
        vm.prank(bob);
        vm.expectRevert(PublicBasketCreator.Closed.selector);
        creator.create("Mix", "MIX", _toks(), _w(50, 50));
        vm.prank(owner);
        creator.create("Mix", "MIX", _toks(), _w(50, 50));
    }

    function test_unlistStopsNewBasketsOnly() public {
        vm.prank(bob);
        (, address b) = creator.create("Mix", "MIX", _toks(), _w(50, 50));
        vm.prank(owner);
        creator.unlist(address(tokB));
        assertEq(creator.listedTokens().length, 1);
        vm.prank(bob);
        vm.expectRevert(abi.encodeWithSelector(PublicBasketCreator.NotListed.selector, address(tokB)));
        creator.create("Mix2", "MIX2", _toks(), _w(50, 50));
        assertEq(PrivacyBasket(b).componentCount(), 2);
    }

    function test_ownerOnlyAdminPowers_andHandBack() public {
        vm.startPrank(bob);
        vm.expectRevert(PublicBasketCreator.NotOwner.selector);
        creator.pauseVault();
        vm.expectRevert(PublicBasketCreator.NotOwner.selector);
        creator.handBackAdmin(bob);
        vm.expectRevert(PublicBasketCreator.NotOwner.selector);
        creator.list(address(tokA), address(feedA), AGE);
        vm.expectRevert(PublicBasketCreator.NotOwner.selector);
        creator.setFee(0);
        vm.stopPrank();

        vm.startPrank(owner);
        creator.pauseVault();
        assertTrue(vault.paused());
        creator.unpauseVault();
        assertFalse(vault.paused());
        creator.setVaultGuardian(bob);
        assertEq(vault.guardian(), bob);
        creator.handBackAdmin(owner);
        vm.stopPrank();
        assertEq(vault.admin(), owner);
        // After hand-back the creator can no longer create (the factory checks the vault admin).
        vm.prank(bob);
        vm.expectRevert(PrivacyBasketFactory.NotAdmin.selector);
        creator.create("Mix", "MIX", _toks(), _w(50, 50));
    }

    function test_feeCapAndTwoStepOwnership() public {
        vm.startPrank(owner);
        vm.expectRevert(PublicBasketCreator.BadParams.selector);
        creator.setFee(1_000e6 + 1);
        creator.transferOwnership(bob);
        vm.stopPrank();
        assertEq(creator.owner(), owner);
        vm.prank(makeAddr("eve"));
        vm.expectRevert(PublicBasketCreator.NotPendingOwner.selector);
        creator.acceptOwnership();
        vm.prank(bob);
        creator.acceptOwnership();
        assertEq(creator.owner(), bob);
    }

    function test_listRejectsUsdgAndBadFeed() public {
        vm.startPrank(owner);
        vm.expectRevert(PublicBasketCreator.BadParams.selector);
        creator.list(address(usdg), address(feedU), AGE);
        vm.expectRevert(PublicBasketCreator.BadParams.selector);
        creator.list(address(tokA), address(0xdead), AGE);
        vm.expectRevert(PublicBasketCreator.BadParams.selector);
        creator.list(address(tokA), address(feedA), 3 days);
        vm.stopPrank();
    }

    /// A publicly created basket trades through the same vault flow as an admin-created one.
    function test_publicBasketSettlesLikeAnyOther() public {
        vm.prank(bob);
        (uint256 id,) = creator.create("Half Half", "HALF", _toks(), _w(50, 50));
        PrivacyBasket pb = PrivacyBasket(vault.basketOf(id));
        _deposit(alice, 1000e6);
        for (uint256 i; i < MIN_ORDERS; ++i) _buy(id, 0);
        _skip(WINDOW);
        uint256 net = 5 * (BUY_LOT - BUY_LOT * FEE_BPS / 10_000);
        _settle(id, _buyRoutes(pb, net, 10_000));
        assertEq(uint8(vault.batch(id, 0).status), uint8(PrivacyVault.Status.Settled));
        assertEq(vault.batch(id, 0).price, 100e6);
        assertEq(pb.totalUnits(), 1.24875e18);
    }
}

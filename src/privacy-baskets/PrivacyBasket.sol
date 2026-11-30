// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {IERC20Metadata} from "@openzeppelin/contracts/token/ERC20/extensions/IERC20Metadata.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {Math} from "@openzeppelin/contracts/utils/math/Math.sol";
import {IAggregatorV3, IPrivacyBasket, Route} from "./interfaces/IPrivacyBaskets.sol";

/// @title PrivacyBasket
/// @notice One basket of Privacy Baskets (docs/privacy-baskets/00-spec.md section 4). Holds the component tokens behind
///         every unit in existence. Units are not a token: they exist as notes in the vault and as `totalUnits` here.
///         The recipe, the Chainlink feeds, their age limits and the slippage bound are fixed at creation.
/// @dev Only the vault can call `buy` and `sell`, only during a settlement. Every swap goes to the immutable LI.FI
///      diamond with an exact allowance that is reset to zero. The basket checks its own result against Chainlink and
///      reverts below the bound, so it never trusts the settler's routes. Owed amounts round up, paid amounts round down.
contract PrivacyBasket is IPrivacyBasket, ReentrancyGuard {
    using SafeERC20 for IERC20;

    uint256 public constant UNIT = 1e18;
    uint256 public constant MAX_COMPONENTS = 10;
    uint256 public constant MIN_SLIPPAGE_BPS = 30;
    uint256 public constant MAX_SLIPPAGE_BPS = 300;
    uint256 public constant MAX_FEED_AGE = 2 days;

    address public immutable override vault;
    address public immutable lifi;
    address public immutable usdg;
    uint256 public immutable slipBps;
    address public immutable usdgFeed;
    uint256 public immutable usdgMaxAge;
    uint8 internal immutable _usdgFeedDecimals;

    string public name;
    string public symbol;

    struct Component {
        address token;
        uint256 qty; // base units per UNIT of units
        address feed; // Chainlink token/USD
        uint32 maxAge;
        uint8 feedDecimals;
        uint8 tokenDecimals;
    }

    Component[] internal _components;

    /// @notice Units in existence: unspent unit notes + open sell escrow + unclaimed unit outputs + claim dust.
    uint256 public override totalUnits;

    error NotVault();
    error BadRecipe();
    error BadFeed(address feed);
    error BadRoute(uint256 index);
    error SwapFailed(uint256 index, bytes reason);
    error BelowBound(uint256 value, uint256 bound);
    error TooManyUnits();

    event Bought(uint256 usdgIn, uint256 newUnits, uint256 usdgReturned);
    event Sold(uint256 units, uint256 usdgOut);

    struct FeedConfig {
        address feed;
        uint32 maxAge;
    }

    constructor(
        address vault_,
        address lifi_,
        address usdg_,
        FeedConfig memory usdgFeed_,
        string memory name_,
        string memory symbol_,
        address[] memory tokens,
        uint256[] memory qtys,
        FeedConfig[] memory feeds,
        uint256 slipBps_
    ) {
        uint256 n = tokens.length;
        if (vault_ == address(0) || lifi_.code.length == 0 || usdg_.code.length == 0) revert BadRecipe();
        if (n == 0 || n > MAX_COMPONENTS || qtys.length != n || feeds.length != n) revert BadRecipe();
        if (slipBps_ < MIN_SLIPPAGE_BPS || slipBps_ > MAX_SLIPPAGE_BPS) revert BadRecipe();
        vault = vault_;
        lifi = lifi_;
        if (IERC20Metadata(usdg_).decimals() != 6) revert BadRecipe();
        usdg = usdg_;
        slipBps = slipBps_;
        _usdgFeedDecimals = _checkFeed(usdgFeed_);
        usdgFeed = usdgFeed_.feed;
        usdgMaxAge = usdgFeed_.maxAge;
        name = name_;
        symbol = symbol_;
        for (uint256 i; i < n; ++i) {
            address t = tokens[i];
            if (t.code.length == 0 || t == usdg_ || qtys[i] == 0) revert BadRecipe();
            for (uint256 j; j < i; ++j) if (tokens[j] == t) revert BadRecipe();
            uint8 fd = _checkFeed(feeds[i]);
            _components.push(Component(t, qtys[i], feeds[i].feed, feeds[i].maxAge, fd, IERC20Metadata(t).decimals()));
        }
    }

    function _checkFeed(FeedConfig memory f) internal view returns (uint8 d) {
        if (f.feed.code.length == 0 || f.maxAge == 0 || f.maxAge > MAX_FEED_AGE) revert BadFeed(f.feed);
        d = IAggregatorV3(f.feed).decimals();
        if (d > 18) revert BadFeed(f.feed);
    }

    modifier onlyVault() {
        if (msg.sender != vault) revert NotVault();
        _;
    }

    // ================================================================== views

    function componentCount() external view returns (uint256) {
        return _components.length;
    }

    function component(uint256 i) external view returns (Component memory) {
        return _components[i];
    }

    function components() external view returns (Component[] memory) {
        return _components;
    }

    /// @notice Component base units the basket must hold for `units` (rounded up).
    function required(uint256 units) public view returns (uint256[] memory amounts) {
        uint256 n = _components.length;
        amounts = new uint256[](n);
        for (uint256 i; i < n; ++i) amounts[i] = Math.mulDiv(_components[i].qty, units, UNIT, Math.Rounding.Ceil);
    }

    /// @notice USDG base units per UNIT of units, from Chainlink. Reverts if any feed is unusable (00-spec section 5.3).
    function unitPrice() public view override returns (uint256) {
        uint256 usd18; // dollars, 18 decimals, per UNIT
        uint256 n = _components.length;
        for (uint256 i; i < n; ++i) {
            Component storage c = _components[i];
            uint256 a = _answer(c.feed, c.maxAge);
            // qty base units * (a / 10^fd) dollars per whole token / 10^td base units per whole token, in 1e18
            usd18 += Math.mulDiv(c.qty * a, 1e18, 10 ** (uint256(c.feedDecimals) + c.tokenDecimals));
        }
        uint256 u = _answer(usdgFeed, usdgMaxAge); // dollars per USDG, feed decimals
        // USDG base units = usd18 / 1e18 dollars / (u / 10^ufd) * 10^usdgDecimals; USDG has 6 decimals
        return Math.mulDiv(usd18, 10 ** (uint256(_usdgFeedDecimals) + 6), u * 1e18);
    }

    function _answer(address feed, uint256 maxAge) internal view returns (uint256) {
        (uint80 roundId, int256 answer,, uint256 updatedAt, uint80 answeredInRound) = IAggregatorV3(feed).latestRoundData();
        if (answer <= 0 || updatedAt == 0 || answeredInRound < roundId || updatedAt > block.timestamp) revert BadFeed(feed);
        if (block.timestamp - updatedAt > maxAge) revert BadFeed(feed);
        return uint256(answer);
    }

    // ================================================================== settlement (vault only)

    /// @notice Spends `usdgIn` USDG (already sent here by the vault) on components, mints the units they cover, and
    ///         returns unspent USDG to the vault. Reverts unless the new units are worth at least the bound.
    function buy(uint256 usdgIn, Route[] calldata routes) external override onlyVault nonReentrant returns (uint256 newUnits) {
        uint256 n = _components.length;
        uint256 usdgBefore = IERC20(usdg).balanceOf(address(this));
        if (usdgBefore < usdgIn) revert BelowBound(usdgBefore, usdgIn);
        uint256[] memory before = new uint256[](n);
        for (uint256 i; i < n; ++i) before[i] = IERC20(_components[i].token).balanceOf(address(this));

        uint256 spent;
        for (uint256 r; r < routes.length; ++r) {
            if (routes[r].tokenIn != usdg) revert BadRoute(r);
            spent += routes[r].amountIn;
            if (spent > usdgIn) revert BadRoute(r);
            _swap(r, routes[r]);
        }

        if (spent != usdgIn) revert BadRoute(routes.length); // the whole remainder is spent (review L-1)
        newUnits = type(uint256).max;
        for (uint256 i; i < n; ++i) {
            uint256 got = IERC20(_components[i].token).balanceOf(address(this));
            if (got < before[i]) revert BadRoute(type(uint256).max); // a component may never leave on a buy
            uint256 u = Math.mulDiv(got - before[i], UNIT, _components[i].qty); // floor
            if (u < newUnits) newUnits = u;
        }
        uint256 value = Math.mulDiv(newUnits, unitPrice(), UNIT);
        uint256 bound = Math.mulDiv(usdgIn, 10_000 - slipBps, 10_000, Math.Rounding.Ceil);
        if (value < bound) revert BelowBound(value, bound);
        if (newUnits >= type(uint128).max - totalUnits) revert TooManyUnits();
        totalUnits += newUnits;

        // Everything of this call's USDG that the routes did not use goes back to the vault (surplus there).
        uint256 left = IERC20(usdg).balanceOf(address(this));
        if (left > 0) IERC20(usdg).safeTransfer(vault, left);
        emit Bought(usdgIn, newUnits, left);
    }

    /// @notice Sells the components behind `units` and sends the USDG to the vault. Spends at most the floor share of
    ///         each component for those units. Reverts unless the USDG is worth at least the bound.
    function sell(uint256 units, Route[] calldata routes) external override onlyVault nonReentrant returns (uint256 usdgOut) {
        if (units > totalUnits) revert TooManyUnits();
        uint256 n = _components.length;
        uint256[] memory before = new uint256[](n);
        uint256[] memory allowance = new uint256[](n);
        for (uint256 i; i < n; ++i) {
            before[i] = IERC20(_components[i].token).balanceOf(address(this));
            allowance[i] = Math.mulDiv(_components[i].qty, units, UNIT); // floor: the remaining holders keep the rest
        }
        uint256 usdgBefore = IERC20(usdg).balanceOf(address(this));

        for (uint256 r; r < routes.length; ++r) {
            uint256 k = _indexOf(routes[r].tokenIn);
            if (k == type(uint256).max || routes[r].amountIn > allowance[k]) revert BadRoute(r);
            allowance[k] -= routes[r].amountIn;
            _swap(r, routes[r]);
        }
        for (uint256 i; i < n; ++i) {
            uint256 freed = Math.mulDiv(_components[i].qty, units, UNIT);
            uint256 nowBal = IERC20(_components[i].token).balanceOf(address(this));
            if (nowBal + freed < before[i]) revert BadRoute(type(uint256).max); // never more than the units' share
        }
        usdgOut = IERC20(usdg).balanceOf(address(this)) - usdgBefore;
        uint256 value = Math.mulDiv(units, unitPrice(), UNIT, Math.Rounding.Ceil);
        uint256 bound = Math.mulDiv(value, 10_000 - slipBps, 10_000, Math.Rounding.Ceil);
        if (usdgOut < bound) revert BelowBound(usdgOut, bound);
        totalUnits -= units;
        IERC20(usdg).safeTransfer(vault, usdgOut);
        emit Sold(units, usdgOut);
    }

    function _indexOf(address token) internal view returns (uint256) {
        uint256 n = _components.length;
        for (uint256 i; i < n; ++i) if (_components[i].token == token) return i;
        return type(uint256).max;
    }

    function _swap(uint256 r, Route calldata route) internal {
        if (route.amountIn == 0) revert BadRoute(r);
        IERC20 t = IERC20(route.tokenIn);
        uint256 balBefore = t.balanceOf(address(this));
        t.forceApprove(lifi, route.amountIn);
        (bool ok, bytes memory ret) = lifi.call(route.data);
        if (!ok) revert SwapFailed(r, ret);
        t.forceApprove(lifi, 0);
        // The route may not take more than its stated input (an allowance cap already holds this; checked anyway).
        uint256 balAfter = t.balanceOf(address(this));
        if (balAfter < balBefore && balBefore - balAfter > route.amountIn) revert BadRoute(r);
    }
}

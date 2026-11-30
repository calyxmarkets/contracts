// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";

/// @title CalyxFeeSink
/// @notice Receives Privacy Baskets protocol fees in USDG (docs/privacy-baskets/00-spec.md section 4, DECISIONS D14).
///         `buybackEnabled` is fixed at deploy:
///         - false: `buyback` always reverts, and anyone can forward the USDG to the immutable treasury;
///         - true: the immutable operator may spend at most `maxPerCall` USDG per call, at most once per `cooldown`,
///           through the LI.FI diamond to buy CALYX, and every CALYX bought is burned in the same call. The operator
///           may also forward USDG to the treasury.
/// @dev Holds protocol fees only, never user funds. No admin, no setter, not upgradeable.
contract CalyxFeeSink is ReentrancyGuard {
    using SafeERC20 for IERC20;

    address public constant BURN = 0x000000000000000000000000000000000000dEaD;

    IERC20 public immutable usdg;
    IERC20 public immutable calyx;
    address public immutable lifi;
    address public immutable treasury;
    address public immutable operator;
    bool public immutable buybackEnabled;
    uint256 public immutable maxPerCall;
    uint256 public immutable cooldown;

    uint256 public lastBuyback;
    uint256 public totalBurned;
    uint256 public totalSpent;

    event Forwarded(address indexed to, uint256 amount);
    event BoughtBack(uint256 usdgIn, uint256 calyxBurned);

    error BadParams();
    error BuybackDisabled();
    error NotOperator();
    error TooSoon();
    error TooMuch();
    error SwapFailed(bytes reason);
    error TooLittle(uint256 got, uint256 min);

    constructor(
        address usdg_,
        address calyx_,
        address lifi_,
        address treasury_,
        address operator_,
        bool buybackEnabled_,
        uint256 maxPerCall_,
        uint256 cooldown_
    ) {
        if (usdg_.code.length == 0 || treasury_ == address(0)) revert BadParams();
        if (buybackEnabled_ && (calyx_.code.length == 0 || lifi_.code.length == 0 || operator_ == address(0) || maxPerCall_ == 0)) {
            revert BadParams();
        }
        usdg = IERC20(usdg_);
        calyx = IERC20(calyx_);
        lifi = lifi_;
        treasury = treasury_;
        operator = operator_;
        buybackEnabled = buybackEnabled_;
        maxPerCall = maxPerCall_;
        cooldown = cooldown_;
    }

    /// @notice Sends every USDG held here to the treasury. Anyone may call it when buyback is off; only the operator
    ///         when it is on.
    function forwardToTreasury() external nonReentrant {
        if (buybackEnabled && msg.sender != operator) revert NotOperator();
        uint256 bal = usdg.balanceOf(address(this));
        usdg.safeTransfer(treasury, bal);
        emit Forwarded(treasury, bal);
    }

    /// @notice Buys CALYX with `amount` USDG through one LI.FI route and burns all of it.
    function buyback(uint256 amount, bytes calldata route, uint256 minCalyx) external nonReentrant returns (uint256 burned) {
        if (!buybackEnabled) revert BuybackDisabled();
        if (msg.sender != operator) revert NotOperator();
        if (amount == 0 || amount > maxPerCall) revert TooMuch();
        if (lastBuyback != 0 && block.timestamp < lastBuyback + cooldown) revert TooSoon();
        lastBuyback = block.timestamp;

        uint256 usdgBefore = usdg.balanceOf(address(this));
        uint256 qBefore = calyx.balanceOf(address(this));
        usdg.forceApprove(lifi, amount);
        (bool ok, bytes memory ret) = lifi.call(route);
        if (!ok) revert SwapFailed(ret);
        usdg.forceApprove(lifi, 0);
        uint256 spent = usdgBefore - usdg.balanceOf(address(this));
        if (spent > amount) revert TooMuch();
        burned = calyx.balanceOf(address(this)) - qBefore;
        if (burned < minCalyx || burned == 0) revert TooLittle(burned, minCalyx);
        // Burn everything held, including CALYX anyone sent here.
        uint256 all = calyx.balanceOf(address(this));
        calyx.safeTransfer(BURN, all);
        totalBurned += all;
        totalSpent += spent;
        emit BoughtBack(spent, all);
    }
}

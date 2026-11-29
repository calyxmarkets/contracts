// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {V4PoolKey} from "../interfaces/IShieldPoolTypes.sol";

/// @notice The part of Uniswap v4's IPoolManager that the executor uses, ABI-identical to v4-core (Currency and IHooks
///         encode as addresses; BalanceDelta as int256 with amount0 in the upper 128 bits, amount1 in the lower).
struct V4SwapParams {
    bool zeroForOne;
    int256 amountSpecified; // negative: exact input
    uint160 sqrtPriceLimitX96;
}

interface IPoolManagerMinimal {
    function unlock(bytes calldata data) external returns (bytes memory);
    function swap(V4PoolKey memory key, V4SwapParams memory params, bytes calldata hookData) external returns (int256 swapDelta);
    function sync(address currency) external;
    function settle() external payable returns (uint256 paid);
    function take(address currency, address to, uint256 amount) external;
}

interface IUnlockCallback {
    function unlockCallback(bytes calldata data) external returns (bytes memory);
}

interface IWETH9 {
    function deposit() external payable;
    function withdraw(uint256 amount) external;
}

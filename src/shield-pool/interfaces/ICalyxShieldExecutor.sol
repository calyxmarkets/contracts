// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {V4PoolKey} from "./IShieldPoolTypes.sol";

/// @notice Stateless Uniswap v4 swapper for the pool's netted remainder. docs/shield-pool/00-spec.md s6.
/// @dev Only `pool` may call `swapExactIn`. The pool has already transferred `amountIn` of `tokenIn` to the executor.
///      The executor swaps it through `key` with PoolManager.unlock (exact input, no price limit beyond the extremes),
///      (SPEC 2.2.0: up to a price limit; the unused input goes back too) converting WETH to native ETH and back when the key's currency is address(0), and transfers every unit of output
///      to the pool. It keeps no balance between calls. The pool enforces minOut on its own balance delta.
interface ICalyxShieldExecutor {
    error OnlyPool();
    error OnlyPoolManager();
    error BadKey();

    function pool() external view returns (address);
    function poolManager() external view returns (address);
    function weth() external view returns (address);

    /// @notice Swaps up to `amountIn` exact-in, stopping at `sqrtPriceLimitX96`; sends the output and the unused input back
    ///         to the pool (SPEC 2.2.0 partial fill).
    function swapExactIn(V4PoolKey calldata key, address tokenIn, address tokenOut, uint256 amountIn, uint160 sqrtPriceLimitX96)
        external
        returns (uint256 amountInUsed, uint256 amountOut);
}

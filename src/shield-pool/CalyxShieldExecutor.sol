// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {ICalyxShieldExecutor} from "./interfaces/ICalyxShieldExecutor.sol";
import {V4PoolKey} from "./interfaces/IShieldPoolTypes.sol";
import {IPoolManagerMinimal, IUnlockCallback, IWETH9, V4SwapParams} from "./v4/IPoolManagerMinimal.sol";

/// @title CalyxShieldExecutor
/// @notice Swaps a Shield batch's netted remainder through one Uniswap v4 pool and returns the output to the pool.
/// @dev Stateless: the pool sends `amountIn` first, this contract swaps all of it exact-in inside PoolManager.unlock and
///      sends every unit of output back. A partial fill (the pool ran out of range) reverts, so the batch fails and is
///      refunded. WETH is unwrapped to native ETH when the key's currency is address(0), and output ETH is wrapped.
///      The pool checks minOut on its own balance; this contract trusts nothing it receives.
contract CalyxShieldExecutor is ICalyxShieldExecutor, IUnlockCallback {
    using SafeERC20 for IERC20;

    uint160 internal constant MIN_SQRT_PRICE = 4295128739;
    uint160 internal constant MAX_SQRT_PRICE = 1461446703485210103287273052203988822378723970342;

    address public immutable pool;
    address public immutable poolManager;
    address public immutable weth;

    error PartialFill(); // a swap delta exact input cannot produce

    constructor(address pool_, address poolManager_, address weth_) {
        if (pool_ == address(0) || poolManager_ == address(0) || weth_ == address(0)) revert BadKey();
        pool = pool_;
        poolManager = poolManager_;
        weth = weth_;
    }

    /// @dev WETH.withdraw and PoolManager.take send ETH here; nothing else can.
    receive() external payable {
        if (msg.sender != weth && msg.sender != poolManager) revert OnlyPoolManager();
    }

    function _currency(V4PoolKey calldata key, address token) internal view returns (address) {
        if (token == weth && (key.currency0 == address(0) || key.currency1 == address(0))) return address(0);
        return token;
    }

    function swapExactIn(V4PoolKey calldata key, address tokenIn, address tokenOut, uint256 amountIn, uint160 sqrtPriceLimitX96)
        external
        returns (uint256 amountInUsed, uint256 amountOut)
    {
        if (msg.sender != pool) revert OnlyPool();
        address cIn = _currency(key, tokenIn);
        address cOut = _currency(key, tokenOut);
        bool zeroForOne;
        if (cIn == key.currency0 && cOut == key.currency1) zeroForOne = true;
        else if (cIn == key.currency1 && cOut == key.currency0) zeroForOne = false;
        else revert BadKey();
        if (amountIn == 0 || amountIn > uint256(uint128(type(int128).max))) revert BadKey();
        if (sqrtPriceLimitX96 <= MIN_SQRT_PRICE || sqrtPriceLimitX96 >= MAX_SQRT_PRICE) revert BadKey();

        if (cIn == address(0)) IWETH9(weth).withdraw(amountIn);
        (amountInUsed, amountOut) = abi.decode(
            IPoolManagerMinimal(poolManager).unlock(abi.encode(key, zeroForOne, amountIn, sqrtPriceLimitX96, cIn, cOut)),
            (uint256, uint256)
        );
        uint256 unused = amountIn - amountInUsed;
        if (cIn == address(0) && unused != 0) IWETH9(weth).deposit{value: unused}();
        if (cOut == address(0) && amountOut != 0) IWETH9(weth).deposit{value: amountOut}();
        if (unused != 0) IERC20(tokenIn).safeTransfer(pool, unused);
        if (amountOut != 0) IERC20(tokenOut).safeTransfer(pool, amountOut);
    }

    function unlockCallback(bytes calldata data) external returns (bytes memory) {
        if (msg.sender != poolManager) revert OnlyPoolManager();
        (V4PoolKey memory key, bool zeroForOne, uint256 amountIn, uint160 limit, address cIn, address cOut) =
            abi.decode(data, (V4PoolKey, bool, uint256, uint160, address, address));
        IPoolManagerMinimal pm = IPoolManagerMinimal(poolManager);
        int256 d = pm.swap(
            key, V4SwapParams({zeroForOne: zeroForOne, amountSpecified: -int256(amountIn), sqrtPriceLimitX96: limit}), ""
        );
        int128 a0 = int128(d >> 128);
        int128 a1 = int128(d);
        int128 paid = zeroForOne ? a0 : a1;
        int128 got = zeroForOne ? a1 : a0;
        // exact input up to a price limit: pays at most amountIn, receives zero or more
        if (paid > 0 || uint256(uint128(-paid)) > amountIn || got < 0) revert PartialFill();
        uint256 used = uint256(uint128(-paid));
        uint256 out = uint256(uint128(got));
        if (used != 0) {
            if (cIn == address(0)) {
                pm.settle{value: used}();
            } else {
                pm.sync(cIn);
                IERC20(cIn).safeTransfer(poolManager, used);
                pm.settle();
            }
        }
        if (out != 0) pm.take(cOut, address(this), out);
        return abi.encode(used, out);
    }
}

// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {Math} from "@openzeppelin/contracts/utils/math/Math.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {V4PoolKey} from "../../src/shield-pool/interfaces/IShieldPoolTypes.sol";
import {IUnlockCallback, V4SwapParams} from "../../src/shield-pool/v4/IPoolManagerMinimal.sol";

contract MockToken is ERC20 {
    uint8 internal immutable _dec;
    uint256 public transferFeeBps; // hostile: fee on transfer

    constructor(string memory n, uint8 d) ERC20(n, n) {
        _dec = d;
    }

    function decimals() public view override returns (uint8) {
        return _dec;
    }

    function mint(address to, uint256 a) external {
        _mint(to, a);
    }

    function setTransferFee(uint256 bps) external {
        transferFeeBps = bps;
    }

    function _update(address from, address to, uint256 value) internal override {
        if (transferFeeBps != 0 && from != address(0) && to != address(0)) {
            uint256 f = value * transferFeeBps / 10_000;
            super._update(from, address(0xdead), f);
            value -= f;
        }
        super._update(from, to, value);
    }
}

contract MockWETH is ERC20 {
    constructor() ERC20("WETH", "WETH") {}

    function deposit() external payable {
        _mint(msg.sender, msg.value);
    }

    function withdraw(uint256 a) external {
        _burn(msg.sender, a);
        (bool ok,) = msg.sender.call{value: a}("");
        require(ok, "eth");
    }

    receive() external payable {
        _mint(msg.sender, msg.value);
    }
}

/// @notice Accepts exactly the public-signal sets a test allowed (proof bytes ignored).
contract MockVerifier {
    mapping(bytes32 => bool) public allowed;
    bool public acceptAll;

    function allow(uint256[8] calldata s) external {
        allowed[keccak256(abi.encode(s))] = true;
    }

    function setAcceptAll(bool v) external {
        acceptAll = v;
    }

    function verifyProof(uint256[24] calldata, uint256[8] calldata s) external view returns (bool) {
        return acceptAll || allowed[keccak256(abi.encode(s))];
    }
}

/// @notice Chainlink-style feed with round history (phase 1). `set` opens a new round at the current time.
contract MockFeed {
    struct R {
        int256 answer;
        uint256 updatedAt;
        uint80 answeredInRound;
    }

    uint8 public decimals;
    uint80 public roundId;
    mapping(uint80 => R) internal _r;
    bool public broken;
    uint80 internal constant PHASE = uint80(1) << 64;

    constructor(uint8 d, int256 a) {
        decimals = d;
        roundId = PHASE + 1;
        _r[roundId] = R(a, block.timestamp, roundId);
    }

    function set(int256 a) external {
        roundId += 1;
        _r[roundId] = R(a, block.timestamp, roundId);
    }

    /// @dev Rewrites the latest round's timestamp (tests for staleness).
    function setUpdatedAt(uint256 t) external {
        _r[roundId].updatedAt = t;
    }

    function setRounds(uint80 r, uint80 ar) external {
        // marks the latest round incomplete (answeredInRound < roundId) when ar < r
        _r[roundId].answeredInRound = roundId - (r - ar);
    }

    function setBroken(bool b) external {
        broken = b;
    }

    function answer() external view returns (int256) {
        return _r[roundId].answer;
    }

    function getRoundData(uint80 id) public view returns (uint80, int256, uint256, uint256, uint80) {
        require(!broken, "broken");
        R memory x = _r[id];
        require(x.updatedAt != 0, "no round");
        return (id, x.answer, x.updatedAt, x.updatedAt, x.answeredInRound);
    }

    function latestRoundData() external view returns (uint80, int256, uint256, uint256, uint80) {
        return getRoundData(roundId);
    }
}

/// @notice A tiny Uniswap v4 PoolManager stand-in: one constant price per pair, a fee, flash accounting with
///         sync/settle/take and a final zero-delta check, native ETH as address(0). Modes simulate hostile pools.
contract MockPoolManager {
    // price: currency1 units per currency0 unit = num / den
    uint256 public num = 1;
    uint256 public den = 1;
    uint256 public feePips = 625; // 0.0625 %
    uint8 public mode; // 0 normal, 1 partial fill (takes half), 2 revert, 3 output zero
    uint256 public capacity = type(uint256).max; // most input one swap can fill before reaching its price limit
    address internal _locker;
    address internal _synced;
    uint256 internal _syncedBal;
    mapping(address => int256) internal _delta;
    address[] internal _touched;

    function setPrice(uint256 n, uint256 d) external {
        num = n;
        den = d;
    }

    function setMode(uint8 m) external {
        mode = m;
    }

    function setCapacity(uint256 c) external {
        capacity = c;
    }

    /// @dev sqrt(currency1 per currency0) * 2^96 of the constant mock price.
    function sqrtPriceX96() public view returns (uint256) {
        return Math.sqrt(Math.mulDiv(num, 1 << 192, den));
    }

    function setFeePips(uint256 f) external {
        feePips = f;
    }

    receive() external payable {}

    function _bal(address c) internal view returns (uint256) {
        return c == address(0) ? address(this).balance : IERC20(c).balanceOf(address(this));
    }

    function _add(address c, int256 v) internal {
        _delta[c] += v;
        _touched.push(c);
    }

    function unlock(bytes calldata data) external returns (bytes memory r) {
        require(_locker == address(0), "locked");
        _locker = msg.sender;
        r = IUnlockCallback(msg.sender).unlockCallback(data);
        for (uint256 i; i < _touched.length; ++i) {
            require(_delta[_touched[i]] == 0, "CurrencyNotSettled");
        }
        delete _touched;
        _locker = address(0);
    }

    function swap(V4PoolKey memory key, V4SwapParams memory p, bytes calldata) external returns (int256) {
        require(msg.sender == _locker, "not locker");
        require(mode != 2, "pool reverted");
        require(p.amountSpecified < 0, "exact in only");
        // like v4: a limit on the wrong side of the current price reverts (PriceLimitAlreadyExceeded)
        uint256 sp = sqrtPriceX96();
        if (p.zeroForOne) require(p.sqrtPriceLimitX96 < sp, "PriceLimitAlreadyExceeded");
        else require(p.sqrtPriceLimitX96 > sp, "PriceLimitAlreadyExceeded");
        uint256 amountIn = uint256(-p.amountSpecified);
        if (amountIn > capacity) amountIn = capacity;
        if (mode == 1) amountIn /= 2;
        uint256 out = p.zeroForOne ? amountIn * num / den : amountIn * den / num;
        out = out * (1_000_000 - feePips) / 1_000_000;
        if (mode == 3) out = 0;
        (address cIn, address cOut) = p.zeroForOne ? (key.currency0, key.currency1) : (key.currency1, key.currency0);
        _add(cIn, -int256(amountIn));
        _add(cOut, int256(out));
        int128 a0 = p.zeroForOne ? -int128(int256(amountIn)) : int128(int256(out));
        int128 a1 = p.zeroForOne ? int128(int256(out)) : -int128(int256(amountIn));
        return (int256(a0) << 128) | int256(uint256(uint128(a1)));
    }

    function sync(address c) external {
        _synced = c;
        _syncedBal = _bal(c);
    }

    function settle() external payable returns (uint256 paid) {
        if (msg.value != 0) {
            paid = msg.value;
            _add(address(0), int256(paid));
        } else {
            paid = _bal(_synced) - _syncedBal;
            _add(_synced, int256(paid));
        }
    }

    function take(address c, address to, uint256 amount) external {
        _add(c, -int256(amount));
        if (c == address(0)) {
            (bool ok,) = to.call{value: amount}("");
            require(ok, "eth");
        } else {
            IERC20(c).transfer(to, amount);
        }
    }
}

// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";

contract PBToken is ERC20 {
    uint8 internal immutable _dec;

    constructor(string memory n, uint8 d) ERC20(n, n) {
        _dec = d;
    }

    function decimals() public view override returns (uint8) {
        return _dec;
    }

    function mint(address to, uint256 a) external {
        _mint(to, a);
    }

    function burnFrom(address from, uint256 a) external {
        _burn(from, a);
    }
}

/// @dev Takes 1% on every transfer.
contract PBFeeToken is PBToken {
    constructor() PBToken("FOT", 18) {}

    function _update(address from, address to, uint256 v) internal override {
        if (from != address(0) && to != address(0)) {
            uint256 fee = v / 100;
            super._update(from, address(0), fee);
            v -= fee;
        }
        super._update(from, to, v);
    }
}

/// @dev Can be paused like an issuer-controlled token.
contract PBPausableToken is PBToken {
    bool public paused;

    constructor() PBToken("PAUS", 18) {}

    function setPaused(bool p) external {
        paused = p;
    }

    function _update(address from, address to, uint256 v) internal override {
        require(!paused || from == address(0), "paused");
        super._update(from, to, v);
    }
}

contract PBAggregator {
    uint8 public decimals;
    int256 public answer;
    uint256 public updatedAt;
    uint80 public roundId = 1;
    uint80 public answeredInRound = 1;

    constructor(uint8 d, int256 a) {
        decimals = d;
        answer = a;
        updatedAt = block.timestamp;
    }

    function set(int256 a, uint256 t) external {
        answer = a;
        updatedAt = t;
        roundId++;
        answeredInRound = roundId;
    }

    function setIncomplete() external {
        answeredInRound = roundId - 1;
    }

    function latestRoundData() external view returns (uint80, int256, uint256, uint256, uint80) {
        return (roundId, answer, updatedAt, updatedAt, answeredInRound);
    }
}

contract PBVerifier {
    bool public ok = true;

    function set(bool v) external {
        ok = v;
    }

    function verifyProof(uint256[24] calldata, uint256[9] calldata) external view returns (bool) {
        return ok;
    }
}

/// @dev Stand-in for the LI.FI diamond. Calldata: abi.encode(tokenIn, amountIn, tokenOut, amountOut, recipient).
///      Pulls `amountIn` from the caller and mints `amountOut` of `tokenOut` (or sends ETH when tokenOut is 0).
contract PBLifi {
    bool public fail;
    address public reenterTarget;
    bytes public reenterData;

    function setFail(bool f) external {
        fail = f;
    }

    function setReenter(address t, bytes calldata d) external {
        reenterTarget = t;
        reenterData = d;
    }

    receive() external payable {}

    fallback() external payable {
        require(!fail, "lifi: fail");
        (address tokenIn, uint256 amountIn, address tokenOut, uint256 amountOut, address recipient) =
            abi.decode(msg.data, (address, uint256, address, uint256, address));
        if (reenterTarget != address(0)) {
            (bool ok, bytes memory ret) = reenterTarget.call(reenterData);
            if (!ok) {
                assembly {
                    revert(add(ret, 32), mload(ret))
                }
            }
        }
        IERC20(tokenIn).transferFrom(msg.sender, address(this), amountIn);
        if (tokenOut == address(0)) {
            (bool ok,) = recipient.call{value: amountOut}("");
            require(ok, "eth");
        } else {
            PBToken(tokenOut).mint(recipient, amountOut);
        }
    }
}

function lifiData(address tokenIn, uint256 amountIn, address tokenOut, uint256 amountOut, address recipient) pure returns (bytes memory) {
    return abi.encode(tokenIn, amountIn, tokenOut, amountOut, recipient);
}

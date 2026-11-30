// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

/// @notice Shared types and small interfaces of Privacy Baskets (docs/privacy-baskets).

interface IAggregatorV3 {
    function decimals() external view returns (uint8);
    function latestRoundData()
        external
        view
        returns (uint80 roundId, int256 answer, uint256 startedAt, uint256 updatedAt, uint80 answeredInRound);
}

interface ISpendVerifier {
    function verifyProof(uint256[24] calldata proof, uint256[9] calldata pubSignals) external view returns (bool);
}

interface IHasher2 {
    function hash2(uint256 a, uint256 b) external pure returns (uint256);
}

interface IHasher3 {
    function hash3(uint256 a, uint256 b, uint256 c) external pure returns (uint256);
}

/// @notice One LI.FI call: spend exactly `amountIn` of `tokenIn` (an exact allowance) with calldata quoted off chain
///         with the calling contract as sender and receiver.
struct Route {
    address tokenIn;
    uint256 amountIn;
    bytes data;
}

interface IPrivacyBasket {
    function vault() external view returns (address);
    function totalUnits() external view returns (uint256);
    function unitPrice() external view returns (uint256);
    function buy(uint256 usdgIn, Route[] calldata routes) external returns (uint256 newUnits);
    function sell(uint256 units, Route[] calldata routes) external returns (uint256 usdgOut);
}

interface IPrivacyVaultRegistry {
    function registerBasket(address basket) external returns (uint256 basketId);
    function admin() external view returns (address);
    function usdg() external view returns (address);
    function lifi() external view returns (address);
}

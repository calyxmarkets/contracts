// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {PrivacyBasket} from "./PrivacyBasket.sol";
import {IPrivacyVaultRegistry} from "./interfaces/IPrivacyBaskets.sol";

/// @title PrivacyBasketFactory
/// @notice Creates Privacy Baskets with a fixed recipe and registers them in the vault. Only the vault's admin can
///         create one. Additive: nothing here can change or remove a basket.
contract PrivacyBasketFactory {
    IPrivacyVaultRegistry public immutable vault;
    address public immutable usdgFeed;
    uint32 public immutable usdgMaxAge;

    address[] public all;

    event BasketCreated(uint256 indexed basketId, address basket, string name, string symbol);

    error NotAdmin();
    error BadParams();

    constructor(address vault_, address usdgFeed_, uint32 usdgMaxAge_) {
        if (vault_ == address(0) || usdgFeed_ == address(0) || usdgMaxAge_ == 0) revert BadParams();
        vault = IPrivacyVaultRegistry(vault_);
        usdgFeed = usdgFeed_;
        usdgMaxAge = usdgMaxAge_;
    }

    function create(
        string calldata name,
        string calldata symbol,
        address[] calldata tokens,
        uint256[] calldata qtys,
        PrivacyBasket.FeedConfig[] calldata feeds,
        uint256 slipBps
    ) external returns (uint256 basketId, address basket) {
        if (msg.sender != vault.admin()) revert NotAdmin();
        basket = address(
            new PrivacyBasket(
                address(vault), vault.lifi(), vault.usdg(), PrivacyBasket.FeedConfig(usdgFeed, usdgMaxAge), name, symbol, tokens, qtys, feeds, slipBps
            )
        );
        basketId = vault.registerBasket(basket);
        all.push(basket);
        emit BasketCreated(basketId, basket, name, symbol);
    }

    function count() external view returns (uint256) {
        return all.length;
    }
}

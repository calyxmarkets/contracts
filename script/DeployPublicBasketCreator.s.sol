// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {Script, console2} from "forge-std/Script.sol";
import {PublicBasketCreator} from "../src/privacy-baskets/PublicBasketCreator.sol";

interface IVaultAdmin {
    function admin() external view returns (address);
    function setAdmin(address a) external;
    function guardian() external view returns (address);
    function basketCount() external view returns (uint256);
}

/// @notice D25: deploys PublicBasketCreator, lists every token of the initial baskets with its feed (from
///         config/privacy-baskets.toml), and hands the vault's admin role to it. Must be broadcast by the current admin.
///         The creator's owner is the current admin, who keeps pause, unpause, guardian and can hand admin back.
///   forge script script/DeployPublicBasketCreator.s.sol --rpc-url https://rpc.mainnet.chain.robinhood.com --account <admin>
contract DeployPublicBasketCreator is Script {
    string cfg;

    function run() external returns (PublicBasketCreator c) {
        require(block.chainid == 4663, "Robinhood Chain 4663 only");
        cfg = vm.readFile(vm.envOr("PB_CONFIG", string("config/privacy-baskets.toml")));
        string memory dep = vm.readFile("deployments/robinhood-mainnet-privacy-baskets.json");
        IVaultAdmin vault = IVaultAdmin(vm.parseJsonAddress(dep, ".PrivacyVault"));
        address factory = vm.parseJsonAddress(dep, ".PrivacyBasketFactory");
        address treasury = vm.parseTomlAddress(cfg, ".roles.treasury");
        uint256 fee = vm.parseTomlUint(cfg, ".public_baskets.creation_fee");
        address admin = vault.admin();
        address guardian = vault.guardian();
        uint256 baskets = vault.basketCount();

        vm.startBroadcast();
        c = new PublicBasketCreator(factory, admin, treasury, fee);
        uint256 n;
        while (vm.keyExistsToml(cfg, string.concat(".baskets[", vm.toString(n), "]"))) {
            string memory k = string.concat(".baskets[", vm.toString(n), "]");
            address[] memory tokens = vm.parseTomlAddressArray(cfg, string.concat(k, ".tokens"));
            address[] memory feeds = vm.parseTomlAddressArray(cfg, string.concat(k, ".feeds"));
            uint256[] memory ages = vm.parseTomlUintArray(cfg, string.concat(k, ".max_ages"));
            for (uint256 i; i < tokens.length; ++i) {
                (address f,) = c.listing(tokens[i]);
                if (f == address(0)) c.list(tokens[i], feeds[i], uint32(ages[i]));
            }
            n++;
        }
        vault.setAdmin(address(c));
        // The baskets the vault does not have yet (config entries from index `baskets` on), created by the creator's
        // owner, who pays no creation fee. Stock feeds must be fresh, so run it while the feeds are inside max_age.
        uint256 created;
        for (uint256 i = baskets; i < n; ++i) {
            string memory k = string.concat(".baskets[", vm.toString(i), "]");
            uint256[] memory w = vm.parseTomlUintArray(cfg, string.concat(k, ".weights"));
            c.create(
                vm.parseTomlString(cfg, string.concat(k, ".name")),
                vm.parseTomlString(cfg, string.concat(k, ".symbol")),
                vm.parseTomlAddressArray(cfg, string.concat(k, ".tokens")),
                w
            );
            created++;
        }
        vm.stopBroadcast();

        require(vault.admin() == address(c), "admin hand-over");
        require(vault.guardian() == guardian && vault.basketCount() == baskets + created, "vault unchanged otherwise");
        require(c.owner() == admin && c.open() && c.creationFee() == fee, "creator state");
        string memory json = vm.serializeAddress("pbc", "PublicBasketCreator", address(c));
        vm.writeJson(json, "deployments/robinhood-mainnet-privacy-baskets.creator.json");
        console2.log("PublicBasketCreator", address(c));
        console2.log("listed tokens", c.listedTokens().length);
    }
}

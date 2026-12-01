// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {Script, console2} from "forge-std/Script.sol";
import {stdToml} from "forge-std/StdToml.sol";
import {CalyxPrivatePerps} from "../src/private-perps/CalyxPrivatePerps.sol";
import {PerpBatchVerifier} from "../src/private-perps/PerpBatchVerifier.sol";
import {PerpCloseVerifier} from "../src/private-perps/PerpCloseVerifier.sol";
import {MarketParams} from "../src/private-perps/interfaces/IPrivatePerpsTypes.sol";
import {IChainlinkAggregator} from "../src/shield-pool/interfaces/IChainlinkAggregator.sol";

/// @notice Deploys Private Perps from config/private-perps.toml: the two perps verifiers, CalyxPrivatePerps (reusing the
///         live Shield JoinSplit verifier and Poseidon contracts) and its markets, then hands admin to the configured
///         admin. Simulate first (no --broadcast); broadcast only with the keystore:
///           forge script script/DeployPrivatePerps.s.sol --rpc-url $RPC --account calyx-deployer [--broadcast]
///         On chain 4663 it refuses development verifier keys, a missing operator, and any stale or empty feed.
interface IArbSys {
    function arbBlockNumber() external view returns (uint256);
}

contract DeployPrivatePerps is Script {
    using stdToml for string;

    function run() external returns (CalyxPrivatePerps perps) {
        string memory t = vm.readFile("config/private-perps.toml");
        address operator = t.readAddress(".roles.operator");
        bytes32 operatorKey = t.readBytes32(".roles.operator_key");
        address admin = t.readAddress(".roles.admin");
        require(operator != address(0) && operatorKey != bytes32(0), "set roles.operator and roles.operator_key in config/private-perps.toml");
        require(admin != address(0), "admin");

        uint256 n;
        while (vm.keyExistsToml(t, string.concat(".markets[", vm.toString(n), "]"))) n++;
        require(n > 0, "no markets");

        vm.startBroadcast();
        address deployer = msg.sender;
        PerpBatchVerifier bv = new PerpBatchVerifier();
        PerpCloseVerifier cv = new PerpCloseVerifier();
        if (block.chainid == 4663) {
            require(!bv.DEVELOPMENT_KEY() && !cv.DEVELOPMENT_KEY(), "development verifier keys: run the ceremony first");
        }
        perps = new CalyxPrivatePerps(
            CalyxPrivatePerps.Config({
                usdg: t.readAddress(".core.usdg"),
                joinSplitVerifier: t.readAddress(".core.joinsplit_verifier"),
                batchVerifier: address(bv),
                closeVerifier: address(cv),
                hasher2: t.readAddress(".core.hasher2"),
                hasher3: t.readAddress(".core.hasher3"),
                admin: deployer, // lists the markets below, then proposes the configured admin
                guardian: t.readAddress(".roles.guardian"),
                operator: operator,
                operatorKey: operatorKey,
                escapeDelay: uint32(t.readUint(".core.escape_delay")),
                genesis: uint64(block.timestamp)
            })
        );
        for (uint256 i; i < n; ++i) {
            string memory k = string.concat(".markets[", vm.toString(i), "]");
            MarketParams memory p = MarketParams({
                feed: t.readAddress(string.concat(k, ".feed")),
                maxOracleAge: uint32(t.readUint(string.concat(k, ".max_oracle_age"))),
                batchSeconds: uint32(t.readUint(string.concat(k, ".batch_seconds"))),
                maxLeverage: uint16(t.readUint(string.concat(k, ".max_leverage"))),
                openFeeBps: uint16(t.readUint(string.concat(k, ".open_fee_bps"))),
                closeFeeBps: uint16(t.readUint(string.concat(k, ".close_fee_bps"))),
                maintBps: uint16(t.readUint(string.concat(k, ".maint_bps"))),
                execFee: uint64(t.readUint(string.concat(k, ".exec_fee"))),
                maxOiPerSide: uint128(t.readUint(string.concat(k, ".max_oi_per_side"))),
                strictRound: t.readBool(string.concat(k, ".strict_round"))
            });
            perps.setMarket(uint32(i), p);
            (uint256 price,) = perps.priceOf(uint32(i)); // reverts on a stale, empty or out-of-range feed
            console2.log(t.readString(string.concat(k, ".name")), "market", i, price);
        }
        if (admin != deployer) perps.proposeAdmin(admin);
        vm.stopBroadcast();

        console2.log("CalyxPrivatePerps", address(perps));
        console2.log("PerpBatchVerifier", address(bv));
        console2.log("PerpCloseVerifier", address(cv));
        console2.log("admin proposed (accept from the admin wallet):", admin);
        string memory obj = "pp";
        vm.serializeUint(obj, "chainId", block.chainid);
        vm.serializeAddress(obj, "perps", address(perps));
        vm.serializeAddress(obj, "batchVerifier", address(bv));
        vm.serializeAddress(obj, "closeVerifier", address(cv));
        vm.serializeAddress(obj, "operator", operator);
        vm.serializeBytes32(obj, "operatorKey", operatorKey);
        vm.serializeUint(obj, "genesis", block.timestamp);
        // Robinhood Chain is an Arbitrum chain: block.number is the L1 block there; ArbSys gives the chain's own block.
        uint256 l2Block = block.chainid == 4663 || block.chainid == 46630 ? IArbSys(address(100)).arbBlockNumber() : block.number;
        vm.serializeUint(obj, "startBlock", l2Block);
        vm.serializeString(obj, "specVersion", "1.0.0");
        string memory json = vm.serializeUint(obj, "markets", n);
        string memory net = block.chainid == 4663 ? "robinhood-mainnet" : vm.toString(block.chainid);
        vm.writeJson(json, string.concat("deployments/", net, "-private-perps.dryrun.json"));
    }
}

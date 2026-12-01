// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {Script, console2} from "forge-std/Script.sol";
import {CalyxPrivatePerps} from "../src/private-perps/CalyxPrivatePerps.sol";
import {PerpBatchVerifier} from "../src/private-perps/PerpBatchVerifier.sol";
import {PerpCloseVerifier} from "../src/private-perps/PerpCloseVerifier.sol";
import {MarketParams} from "../src/private-perps/interfaces/IPrivatePerpsTypes.sol";
import {JoinSplitVerifier} from "../src/shield-pool/JoinSplitVerifier.sol";
import {PoseidonT4} from "../src/shield-pool/PoseidonT4.sol";
import {PoseidonT3} from "../src/shield-pool/PoseidonT3.sol";
import {MockToken, MockFeed} from "../test/shield-pool/Mocks.sol";

/// @notice SMOKE TEST ONLY: anvil (31337) or Robinhood Chain Testnet (46630). Mock USDG and price feed, the real verifiers,
///         the contract and one market, plus 100,000 mock USDG of liquidity. Optionally funds throwaway test wallets
///         (FUND_TO, comma-separated) with FUND_WEI of ETH and 10,000 mock USDG each. Writes
///         deployments/<chain>-private-perps.json for the operator and the e2e test. Refuses any other chain, and
///         development verifier keys on the testnet.
///           OPERATOR=<addr> OPERATOR_KEY=<bytes32> forge script script/PrivatePerpsLocal.s.sol --rpc-url <rpc> --broadcast ...
contract PrivatePerpsLocal is Script {
    function run() external {
        require(block.chainid == 31337 || block.chainid == 46630, "anvil or testnet only");
        address operator = vm.envAddress("OPERATOR");
        bytes32 operatorKey = vm.envBytes32("OPERATOR_KEY");
        address[] memory fundTo = vm.envOr("FUND_TO", ",", new address[](0));
        uint256 fundWei = vm.envOr("FUND_WEI", uint256(0));
        vm.startBroadcast();
        address me = msg.sender;
        MockToken usdg = new MockToken("USDG", 6);
        MockFeed feed = new MockFeed(8, 200e8);
        PerpBatchVerifier bv = new PerpBatchVerifier();
        PerpCloseVerifier cv = new PerpCloseVerifier();
        if (block.chainid == 46630) require(!bv.DEVELOPMENT_KEY() && !cv.DEVELOPMENT_KEY(), "production keys on the testnet");
        CalyxPrivatePerps perps = new CalyxPrivatePerps(
            CalyxPrivatePerps.Config({
                usdg: address(usdg),
                joinSplitVerifier: address(new JoinSplitVerifier()),
                batchVerifier: address(bv),
                closeVerifier: address(cv),
                hasher2: address(new PoseidonT3()),
                hasher3: address(new PoseidonT4()),
                admin: me,
                guardian: me,
                operator: operator,
                operatorKey: operatorKey,
                escapeDelay: 1 hours,
                genesis: uint64(block.timestamp)
            })
        );
        perps.setMarket(
            0,
            MarketParams({
                feed: address(feed),
                maxOracleAge: 1 days,
                batchSeconds: 10,
                maxLeverage: 20,
                openFeeBps: 6,
                closeFeeBps: 6,
                maintBps: 100,
                execFee: 100_000,
                maxOiPerSide: 1_000_000e6,
                strictRound: false
            })
        );
        usdg.mint(me, 1_000_000e6);
        usdg.approve(address(perps), type(uint256).max);
        perps.addLiquidity(100_000e6);
        for (uint256 i; i < fundTo.length; ++i) {
            usdg.mint(fundTo[i], 10_000e6);
            if (fundWei > 0) payable(fundTo[i]).transfer(fundWei);
        }
        vm.stopBroadcast();

        string memory obj = "local";
        vm.serializeUint(obj, "chainId", block.chainid);
        vm.serializeAddress(obj, "usdg", address(usdg));
        vm.serializeAddress(obj, "feed", address(feed));
        vm.serializeUint(obj, "startBlock", block.number);
        string memory json = vm.serializeAddress(obj, "perps", address(perps));
        vm.writeJson(json, string.concat("deployments/", vm.toString(block.chainid), "-private-perps.json"));
        console2.log("perps", address(perps));
    }
}

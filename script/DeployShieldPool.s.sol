// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {Script, console2} from "forge-std/Script.sol";
import {VmSafe} from "forge-std/Vm.sol";
import {stdJson} from "forge-std/StdJson.sol";
import {CalyxShieldPool} from "../src/shield-pool/CalyxShieldPool.sol";
import {PoseidonT4} from "../src/shield-pool/PoseidonT4.sol";
import {JoinSplitVerifier} from "../src/shield-pool/JoinSplitVerifier.sol";
import {V4PoolKey} from "../src/shield-pool/interfaces/IShieldPoolTypes.sol";

/// @notice Deploys the Calyx Shield pool on Robinhood Chain mainnet 4663: PoseidonT4, JoinSplitVerifier (the Calyx ceremony
///         key, circuits/shield-pool/CEREMONY.md) and CalyxShieldPool (which deploys its executor), lists USDG and WETH
///         with their Chainlink feeds and pair 0 (WETH/USDG through the hookless 0.05 % ETH/USDG Uniswap v4 pool).
///         Reuses Calyx Shield's PoseidonT3 (stateless, deployments/<network>-shield.json shieldHasher).
///         Signed by the admin keystore (`--account calyx-admin`), which becomes admin; guardian and treasury come from
///         config/<network>.json roles. Fee 0.10 % (FEE_BPS), max slippage 1 % (MAX_SLIPPAGE_BPS).
///   NETWORK=robinhood-mainnet forge script script/DeployShieldPool.s.sol --tc DeployShieldPool --rpc-url ... --account calyx-admin [--broadcast]
///   After the broadcast: set "startBlock" in deployments/robinhood-mainnet-shield-pool.json to the receipt blockNumber of
///   the pool's creation transaction (block.number on 4663 is the L1 block).
contract DeployShieldPool is Script {
    using stdJson for string;

    address constant POOL_MANAGER = 0x8366a39CC670B4001A1121B8F6A443A643e40951;
    address constant USDG = 0x5fc5360D0400a0Fd4f2af552ADD042D716F1d168;
    address constant WETH = 0x0Bd7D308f8E1639FAb988df18A8011f41EAcAD73;
    address constant ETH_USD = 0x78F3556b67E17Df817D51Ef5a990cDaF09E8d3A9;
    address constant USDG_USD = 0x61B7e5650328764B076A108EFF5fa7282a1B9aD2;
    uint32 constant MAX_AGE = 93_600; // 26 h: the feeds' 24 h heartbeat plus margin

    function run() external returns (CalyxShieldPool pool) {
        bool live = vm.isContext(VmSafe.ForgeContext.ScriptBroadcast);
        require(block.chainid == 4663, "4663 only");
        string memory network = vm.envOr("NETWORK", string("robinhood-mainnet"));
        string memory cfg = vm.readFile(string.concat("config/", network, ".json"));
        address HASHER2 = vm.readFile(string.concat("deployments/", network, "-shield.json")).readAddress(".shieldHasher");
        address admin = msg.sender;
        require(admin == cfg.readAddress(".roles.admin"), "sign with the admin keystore");
        address guardian = cfg.readAddress(".roles.guardian");
        uint16 feeBps = uint16(vm.envOr("FEE_BPS", uint256(10))); // 0.10 %
        address treasury = cfg.readAddress(".roles.treasury");
        uint16 slip = uint16(vm.envOr("MAX_SLIPPAGE_BPS", uint256(100))); // D16
        address[6] memory ext = [HASHER2, POOL_MANAGER, USDG, WETH, ETH_USD, USDG_USD];
        for (uint256 i; i < ext.length; ++i) require(ext[i].code.length != 0, "missing code");
        uint64 genesis = uint64(block.timestamp / 600 * 600);

        vm.startBroadcast(msg.sender);
        PoseidonT4 h3 = new PoseidonT4();
        JoinSplitVerifier v = new JoinSplitVerifier(); // D14: final-ceremony Groth16 behind the uint256[24] adapter
        pool = new CalyxShieldPool(
            CalyxShieldPool.Config({
                admin: admin,
                guardian: guardian,
                verifier: address(v),
                hasher2: HASHER2,
                hasher3: address(h3),
                poolManager: POOL_MANAGER,
                weth: WETH,
                treasury: treasury,
                feeBps: feeBps,
                genesis: genesis
            })
        );
        pool.listAsset(USDG, USDG_USD);
        pool.listAsset(WETH, ETH_USD);
        pool.listPair(
            WETH, USDG, V4PoolKey({currency0: address(0), currency1: USDG, fee: 500, tickSpacing: 10, hooks: address(0)}), slip, MAX_AGE
        );
        vm.stopBroadcast();

        string memory k = "shieldPool";
        vm.serializeUint(k, "chainId", block.chainid);
        vm.serializeString(k, "specVersion", "2.2.0");
        vm.serializeAddress(k, "admin", admin);
        vm.serializeAddress(k, "guardian", guardian);
        vm.serializeAddress(k, "treasury", treasury);
        vm.serializeUint(k, "feeBps", feeBps);
        vm.serializeUint(k, "maxSlippageBps", slip);
        vm.serializeUint(k, "genesis", genesis);
        // block.number on an Arbitrum Orbit chain is the L1 block; the indexer's startBlock (an L2 block) is written
        // after the broadcast from the pool deployment's receipt (see the header).
        vm.serializeUint(k, "startBlock", 0);
        vm.serializeAddress(k, "hasher2", HASHER2);
        vm.serializeAddress(k, "hasher3", address(h3));
        vm.serializeAddress(k, "verifier", address(v));
        vm.serializeAddress(k, "executor", pool.executor());
        string memory out = vm.serializeAddress(k, "pool", address(pool));
        vm.writeJson(out, string.concat("deployments/robinhood-mainnet", live ? "" : ".dryrun", "-shield-pool.json"));
        console2.log("pool", address(pool));
        console2.log("executor", pool.executor());
        console2.log("verifier", address(v));
        console2.log("hasher3", address(h3));
    }
}

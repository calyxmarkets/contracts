// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {Script, console2} from "forge-std/Script.sol";
import {IERC20Metadata} from "@openzeppelin/contracts/token/ERC20/extensions/IERC20Metadata.sol";
import {PrivacyVault} from "../src/privacy-baskets/PrivacyVault.sol";
import {PrivacyBasket} from "../src/privacy-baskets/PrivacyBasket.sol";
import {PrivacyBasketFactory} from "../src/privacy-baskets/PrivacyBasketFactory.sol";
import {CalyxFeeSink} from "../src/privacy-baskets/CalyxFeeSink.sol";
import {SpendPlonkVerifier} from "../src/privacy-baskets/SpendPlonkVerifier.sol";
import {PoseidonT4} from "../src/privacy-baskets/PoseidonT4.sol";
import {PoseidonT3} from "../src/shield-pool/PoseidonT3.sol";
import {IAggregatorV3} from "../src/privacy-baskets/interfaces/IPrivacyBaskets.sol";

/// @notice Deploys Privacy Baskets on Robinhood Chain 4663 in one run (docs/privacy-baskets/GO-LIVE.md):
///         PoseidonT3, PoseidonT4, SpendPlonkVerifier, CalyxFeeSink, PrivacyBasketFactory, PrivacyVault, then every basket
///         of the config with its Chainlink feeds, then hands admin and guardian to the configured addresses.
///         All parameters come from one commented file, config/privacy-baskets.toml (PB_CONFIG overrides the path).
///   Dry run (simulation only, nothing sent):
///     forge script script/DeployPrivacyBaskets.s.sol --rpc-url $RPC --account <keystore> --sender <address>
///   Deploy: the same with --broadcast. The key stays in the encrypted Foundry keystore; it is never read from env or argv.
///   Afterwards: node script/privacy-baskets/record-deployment.mjs (writes deployments/robinhood-mainnet-privacy-baskets.json
///   with blocks and transaction hashes from the broadcast receipts, then regenerates packages/config).
/// Refuses to run when the chain is not 4663, when any configured address is zero or has no code where code is expected,
/// or when any Chainlink feed does not answer with a positive, fresh price.
contract DeployPrivacyBaskets is Script {
    struct Deployed {
        address hasher2;
        address hasher3;
        address verifier;
        address feeSink;
        address factory;
        address vault;
        address[] baskets;
    }

    string internal cfg;

    function _addr(string memory key) internal view returns (address a) {
        a = vm.parseTomlAddress(cfg, key);
        require(a != address(0), string.concat("zero address: ", key));
    }

    function _uint(string memory key) internal view returns (uint256) {
        return vm.parseTomlUint(cfg, key);
    }

    function _checkFeed(address feed, uint256 maxAge) internal view returns (uint256 answer, uint8 dec) {
        require(feed.code.length != 0, "feed has no code");
        dec = IAggregatorV3(feed).decimals();
        (uint80 r, int256 a,, uint256 updatedAt, uint80 ans) = IAggregatorV3(feed).latestRoundData();
        require(a > 0 && updatedAt != 0 && ans >= r, "feed does not answer");
        require(block.timestamp - updatedAt <= maxAge, "feed is stale");
        answer = uint256(a);
    }

    /// An existing hasher from env, accepted only when it returns circomlib's Poseidon test vector; else address(0).
    /// (Shield's copies are compiled with fewer optimizer runs, so their bytes differ while the function is the same.)
    function _reuse(string memory env, bool three) internal view returns (address a) {
        a = vm.envOr(env, address(0));
        if (a == address(0)) return a;
        uint256 got = three ? PoseidonT4(a).hash3(1, 2, 3) : PoseidonT3(a).hash2(1, 2);
        uint256 want = three
            ? 6542985608222806190361240322586112750744169038454362455181422643027100751666
            : 7853200120776062878684798364095072458815029376092732009249414926327459813530;
        require(got == want, string.concat(env, ": not circomlib Poseidon"));
    }

    function run() external returns (Deployed memory d) {
        require(block.chainid == 4663, "Robinhood Chain 4663 only");
        cfg = vm.readFile(vm.envOr("PB_CONFIG", string("config/privacy-baskets.toml")));

        address admin = _addr(".roles.admin");
        address guardian = _addr(".roles.guardian");
        address treasury = _addr(".roles.treasury");
        bool buyback = vm.parseTomlBool(cfg, ".fee_sink.buyback_enabled");
        address operator = buyback ? _addr(".roles.buyback_operator") : vm.parseTomlAddress(cfg, ".roles.buyback_operator");
        address usdg = _addr(".external.usdg");
        // the buyback token is read (and must be non-zero) only when buyback is on
        address calyx = buyback ? _addr(".external.calyx") : vm.parseTomlAddress(cfg, ".external.calyx");
        address lifi = _addr(".external.lifi_diamond");
        address usdgFeed = _addr(".external.usdg_usd_feed");
        uint32 usdgAge = uint32(_uint(".external.usdg_feed_max_age"));
        require(usdg == 0x5fc5360D0400a0Fd4f2af552ADD042D716F1d168, "the circuit fixes this USDG address");
        require(usdg.code.length != 0 && (!buyback || calyx.code.length != 0) && lifi.code.length != 0, "missing code");
        require(IERC20Metadata(usdg).decimals() == 6, "USDG decimals");
        _checkFeed(usdgFeed, usdgAge);

        address deployer = msg.sender;
        vm.startBroadcast();
        // Reuse Calyx's own, already deployed Poseidon hashers when given (same code: Shield's PoseidonT3 and PoseidonT4)
        d.hasher2 = _reuse("PB_HASHER2", false);
        if (d.hasher2 == address(0)) d.hasher2 = address(new PoseidonT3());
        d.hasher3 = _reuse("PB_HASHER3", true);
        if (d.hasher3 == address(0)) d.hasher3 = address(new PoseidonT4());
        d.verifier = address(new SpendPlonkVerifier());
        d.feeSink = address(
            new CalyxFeeSink(usdg, calyx, lifi, treasury, operator, buyback, _uint(".fee_sink.max_per_call"), _uint(".fee_sink.cooldown"))
        );
        address predictedVault = vm.computeCreateAddress(deployer, vm.getNonce(deployer) + 1);
        d.factory = address(new PrivacyBasketFactory(predictedVault, usdgFeed, usdgAge));
        d.vault = address(new PrivacyVault(_params(d, usdg, lifi, deployer)));
        require(d.vault == predictedVault, "vault address prediction");
        d.baskets = _createBaskets(PrivacyBasketFactory(d.factory));
        // Hand over: the deployer only held admin to create the initial baskets.
        PrivacyVault(d.vault).setGuardian(guardian);
        if (admin != deployer) PrivacyVault(d.vault).setAdmin(admin);
        vm.stopBroadcast();
        require(PrivacyVault(d.vault).admin() == admin && PrivacyVault(d.vault).guardian() == guardian, "role hand-over");
        require(!PrivacyVault(d.vault).paused(), "vault paused after deploy");
        require(PrivacyVault(d.vault).basketCount() == d.baskets.length, "basket registration");
        if (admin == deployer) console2.log("WARNING: admin is the deployer key; hand it to the owner's admin address later");

        _write(d);
    }

    function _params(Deployed memory d, address usdg, address lifi, address deployer) internal view returns (PrivacyVault.Params memory p) {
        p.usdg = usdg;
        p.verifier = d.verifier;
        p.hasher2 = d.hasher2;
        p.hasher3 = d.hasher3;
        p.factory = d.factory;
        p.feeSink = d.feeSink;
        p.lifi = lifi;
        p.admin = deployer;
        p.guardian = deployer;
        p.feeBps = _uint(".vault.fee_bps");
        p.buyLot = _uint(".vault.buy_lot");
        p.sellLot = _uint(".vault.sell_lot");
        p.batchWindow = _uint(".vault.batch_window");
        p.minOrders = _uint(".vault.min_orders");
        p.maxWait = _uint(".vault.max_wait");
        p.swapGas = _uint(".vault.swap_gas");
    }

    function _createBaskets(PrivacyBasketFactory factory) internal returns (address[] memory out) {
        uint256 n;
        while (vm.keyExistsToml(cfg, string.concat(".baskets[", vm.toString(n), "]"))) n++;
        require(n > 0, "no baskets in config");
        // PB_MAX_BASKETS: create only the first N now (the admin adds the rest later through the factory)
        uint256 cap = vm.envOr("PB_MAX_BASKETS", n);
        if (cap < n) n = cap;
        out = new address[](n);
        for (uint256 i; i < n; ++i) out[i] = _createBasket(factory, string.concat(".baskets[", vm.toString(i), "]"));
    }

    function _createBasket(PrivacyBasketFactory factory, string memory k) internal returns (address basket) {
        address[] memory tokens = vm.parseTomlAddressArray(cfg, string.concat(k, ".tokens"));
        uint256[] memory weights = vm.parseTomlUintArray(cfg, string.concat(k, ".weights"));
        address[] memory feeds = vm.parseTomlAddressArray(cfg, string.concat(k, ".feeds"));
        uint256[] memory ages = vm.parseTomlUintArray(cfg, string.concat(k, ".max_ages"));
        uint256 unitUsd = vm.parseTomlUint(cfg, string.concat(k, ".unit_usd"));
        uint256 m = tokens.length;
        require(m == weights.length && m == feeds.length && m == ages.length, "basket arrays differ in length");
        uint256 sum;
        uint256[] memory qty = new uint256[](m);
        PrivacyBasket.FeedConfig[] memory fc = new PrivacyBasket.FeedConfig[](m);
        for (uint256 i; i < m; ++i) {
            require(tokens[i] != address(0) && feeds[i] != address(0), "zero address in basket");
            require(tokens[i].code.length != 0, "token has no code");
            (uint256 answer, uint8 fdec) = _checkFeed(feeds[i], ages[i]);
            uint8 tdec = IERC20Metadata(tokens[i]).decimals();
            sum += weights[i];
            // base units so that this slice is worth unitUsd * weight% dollars at today's price
            qty[i] = unitUsd * weights[i] * (10 ** (uint256(tdec) + fdec)) / (100 * answer);
            require(qty[i] > 0, "quantity rounds to zero");
            fc[i] = PrivacyBasket.FeedConfig(feeds[i], uint32(ages[i]));
        }
        require(sum == 100, "weights must sum to 100");
        (, basket) = factory.create(
            vm.parseTomlString(cfg, string.concat(k, ".name")),
            vm.parseTomlString(cfg, string.concat(k, ".symbol")),
            tokens,
            qty,
            fc,
            vm.parseTomlUint(cfg, string.concat(k, ".slip_bps"))
        );
        console2.log("basket", vm.parseTomlString(cfg, string.concat(k, ".symbol")), basket);
    }

    function _write(Deployed memory d) internal {
        string memory o = "pb";
        vm.serializeUint(o, "chainId", block.chainid);
        vm.serializeAddress(o, "PoseidonT3", d.hasher2);
        vm.serializeAddress(o, "PoseidonT4", d.hasher3);
        vm.serializeAddress(o, "SpendPlonkVerifier", d.verifier);
        vm.serializeAddress(o, "CalyxFeeSink", d.feeSink);
        vm.serializeAddress(o, "PrivacyBasketFactory", d.factory);
        vm.serializeAddress(o, "baskets", d.baskets);
        string memory json = vm.serializeAddress(o, "PrivacyVault", d.vault);
        string memory out = vm.envOr("PB_OUT", string("deployments/robinhood-mainnet-privacy-baskets.addresses.json"));
        vm.writeJson(json, out);
        console2.log("vault", d.vault);
        console2.log("written", out);
    }
}

// Read-only post-deploy check of Privacy Baskets (docs/privacy-baskets/GO-LIVE.md step 3). Sends nothing, needs no key.
//   node script/privacy-baskets/verify-deployment.mjs [deployments/robinhood-mainnet-privacy-baskets.json] [config/privacy-baskets.toml]
// Env: PB_RPC_URL (default https://rpc.mainnet.chain.robinhood.com). Run `forge build` first (the verifier bytecode is
// compared with out/SpendPlonkVerifier.sol/SpendPlonkVerifier.json).
// Prints one PASS/FAIL line per check and exits 1 if any check fails.
import { existsSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { createPublicClient, http, getAddress, parseAbi } from "viem";

const here = dirname(fileURLToPath(import.meta.url));
const contracts = join(here, "..", "..");
const depPath = resolve(contracts, process.argv[2] ?? "deployments/robinhood-mainnet-privacy-baskets.json");
const cfgPath = resolve(contracts, process.argv[3] ?? "config/privacy-baskets.toml");
const dep = JSON.parse(readFileSync(depPath, "utf8"));
const toml = readFileSync(cfgPath, "utf8");
const RPC = process.env.PB_RPC_URL ?? "https://rpc.mainnet.chain.robinhood.com";
const pc = createPublicClient({ transport: http(RPC, { retryCount: 5, retryDelay: 1500 }) });

// Minimal TOML reader for this file: `[section]` headers and `key = value` lines (strings, numbers, booleans).
function tomlGet(path) {
  const [sec, key] = path.split(".");
  let cur = null;
  for (const raw of toml.split(/\r?\n/)) {
    const line = raw.replace(/#.*$/, "").trim();
    const h = /^\[([^\]]+)\]$/.exec(line);
    if (h) { cur = h[1]; continue; }
    const kv = /^([A-Za-z0-9_]+)\s*=\s*(.+)$/.exec(line);
    if (kv && cur === sec && kv[1] === key) {
      const v = kv[2].trim();
      if (v.startsWith('"')) return v.slice(1, v.lastIndexOf('"'));
      if (v === "true" || v === "false") return v === "true";
      return BigInt(v);
    }
  }
  throw new Error(`missing ${path} in ${cfgPath}`);
}

const results = [];
const check = (name, ok, detail = "") => { results.push(ok); console.log(`${ok ? "PASS" : "FAIL"}  ${name}${detail ? `  (${detail})` : ""}`); };
const eq = (a, b) => (typeof a === "string" && typeof b === "string" ? a.toLowerCase() === b.toLowerCase() : a === b);
const read = (address, sig, args = []) => {
  const abi = parseAbi([`function ${sig}`]);
  return pc.readContract({ address, abi, functionName: abi[0].name, args });
};

const vault = getAddress(dep.PrivacyVault);
const sink = getAddress(dep.CalyxFeeSink);
const factory = getAddress(dep.PrivacyBasketFactory);

check("chain id is 4663", (await pc.getChainId()) === 4663 && Number(dep.chainId) === 4663);
for (const [k, a] of Object.entries({ vault, sink, factory, verifier: dep.SpendPlonkVerifier, hasher2: dep.PoseidonT3, hasher3: dep.PoseidonT4 })) {
  const code = await pc.getCode({ address: a });
  check(`${k} has code at ${a}`, !!code && code.length > 2);
}

// Vault immutables against the deployment record and the config.
const V = {
  "usdgToken() view returns (address)": tomlGet("external.usdg"),
  "verifier() view returns (address)": dep.SpendPlonkVerifier,
  "hasher2() view returns (address)": dep.PoseidonT3,
  "hasher3() view returns (address)": dep.PoseidonT4,
  "factory() view returns (address)": factory,
  "feeSink() view returns (address)": sink,
  "lifi() view returns (address)": tomlGet("external.lifi_diamond"),
  "feeBps() view returns (uint256)": tomlGet("vault.fee_bps"),
  "buyLot() view returns (uint256)": tomlGet("vault.buy_lot"),
  "sellLot() view returns (uint256)": tomlGet("vault.sell_lot"),
  "batchWindow() view returns (uint256)": tomlGet("vault.batch_window"),
  "minOrders() view returns (uint256)": tomlGet("vault.min_orders"),
  "maxWait() view returns (uint256)": tomlGet("vault.max_wait"),
  "swapGas() view returns (uint256)": tomlGet("vault.swap_gas"),
};
for (const [sig, want] of Object.entries(V)) {
  const got = await read(vault, sig);
  check(`vault.${sig.split("(")[0]} = ${want}`, eq(typeof got === "string" ? got : got, typeof want === "string" ? want : want), `on chain ${got}`);
}

// Fee sink immutables.
const buyback = tomlGet("fee_sink.buyback_enabled");
const S = {
  "usdg() view returns (address)": tomlGet("external.usdg"),
  "calyx() view returns (address)": tomlGet("external.calyx"),
  "lifi() view returns (address)": tomlGet("external.lifi_diamond"),
  "treasury() view returns (address)": tomlGet("roles.treasury"),
  "operator() view returns (address)": tomlGet("roles.buyback_operator"),
  "buybackEnabled() view returns (bool)": buyback,
  "maxPerCall() view returns (uint256)": tomlGet("fee_sink.max_per_call"),
  "cooldown() view returns (uint256)": tomlGet("fee_sink.cooldown"),
};
for (const [sig, want] of Object.entries(S)) {
  const got = await read(sink, sig);
  check(`feeSink.${sig.split("(")[0]} = ${want}`, eq(got, want), `on chain ${got}`);
}

// Factory immutables.
check("factory.vault = vault", eq(await read(factory, "vault() view returns (address)"), vault));
check("factory.usdgFeed = config", eq(await read(factory, "usdgFeed() view returns (address)"), tomlGet("external.usdg_usd_feed")));
check("factory.usdgMaxAge = config", BigInt(await read(factory, "usdgMaxAge() view returns (uint32)")) === tomlGet("external.usdg_feed_max_age"));

// Roles and pause.
const admin = tomlGet("roles.admin"), guardian = tomlGet("roles.guardian");
// D25: once PublicBasketCreator holds the admin role, the configured admin owns the creator instead.
const creatorPath = resolve(contracts, "deployments/robinhood-mainnet-privacy-baskets.creator.json");
const creator = existsSync(creatorPath) ? JSON.parse(readFileSync(creatorPath, "utf8")).PublicBasketCreator : null;
if (creator) {
  check(`vault.admin = PublicBasketCreator ${creator}`, eq(await read(vault, "admin() view returns (address)"), creator));
  check(`creator.owner = ${admin}`, eq(await read(creator, "owner() view returns (address)"), admin));
  check("creator.factory = factory", eq(await read(creator, "factory() view returns (address)"), dep.PrivacyBasketFactory));
  check("creator.treasury = config", eq(await read(creator, "treasury() view returns (address)"), tomlGet("roles.treasury")));
} else {
  check(`vault.admin = ${admin}`, eq(await read(vault, "admin() view returns (address)"), admin));
}
check(`vault.guardian = ${guardian}`, eq(await read(vault, "guardian() view returns (address)"), guardian));
check("vault is not paused", (await read(vault, "paused() view returns (bool)")) === false);

// Baskets: registered in order, pointing at the vault, LI.FI and USDG of the config.
const n = Number(await read(vault, "basketCount() view returns (uint256)"));
// Baskets created later through PublicBasketCreator (D25) are checked the same way, at their on-chain address.
check(creator ? `basket count >= ${dep.baskets.length}` : `basket count = ${dep.baskets.length}`, creator ? n >= dep.baskets.length : n === dep.baskets.length, `on chain ${n}`);
for (let i = 0; i < n; i++) {
  const b = await read(vault, "basketOf(uint256) view returns (address)", [BigInt(i)]);
  if (i < dep.baskets.length) check(`basket ${i} at ${dep.baskets[i]}`, eq(b, dep.baskets[i]));
  check(`basket ${i}.vault = vault`, eq(await read(b, "vault() view returns (address)"), vault));
  check(`basket ${i}.lifi = config`, eq(await read(b, "lifi() view returns (address)"), tomlGet("external.lifi_diamond")));
  check(`basket ${i}.usdg = config`, eq(await read(b, "usdg() view returns (address)"), tomlGet("external.usdg")));
  const slip = Number(await read(b, "slipBps() view returns (uint256)"));
  check(`basket ${i}.slipBps in [30, 300]`, slip >= 30 && slip <= 300, `${slip}`);
}

// Verifier: on-chain runtime code equals the compiled SpendPlonkVerifier, and its constants equal spend.vkey.json.
const art = JSON.parse(readFileSync(join(contracts, "out", "SpendPlonkVerifier.sol", "SpendPlonkVerifier.json"), "utf8"));
const onchain = (await pc.getCode({ address: getAddress(dep.SpendPlonkVerifier) })) ?? "0x";
check("verifier runtime bytecode = compiled SpendPlonkVerifier", onchain.toLowerCase() === art.deployedBytecode.object.toLowerCase(), `${(onchain.length - 2) / 2} bytes`);
const vk = JSON.parse(readFileSync(join(contracts, "..", "apps", "web", "public", "zk", "privacy-baskets", "spend.vkey.json"), "utf8"));
const sol = readFileSync(join(contracts, "src", "privacy-baskets", "SpendPlonkVerifier.sol"), "utf8");
const c = (name) => { const m = new RegExp(`constant\\s+${name}\\s*=\\s*(\\d+)`).exec(sol); return m ? m[1] : null; };
const pairs = [["Qmx", vk.Qm[0]], ["Qmy", vk.Qm[1]], ["Qlx", vk.Ql[0]], ["Qly", vk.Ql[1]], ["Qrx", vk.Qr[0]], ["Qry", vk.Qr[1]], ["Qox", vk.Qo[0]], ["Qoy", vk.Qo[1]],
  ["Qcx", vk.Qc[0]], ["Qcy", vk.Qc[1]], ["S1x", vk.S1[0]], ["S1y", vk.S1[1]], ["S2x", vk.S2[0]], ["S2y", vk.S2[1]], ["S3x", vk.S3[0]], ["S3y", vk.S3[1]],
  ["k1", vk.k1], ["k2", vk.k2], ["X2x1", vk.X_2[0][0]], ["X2x2", vk.X_2[0][1]], ["X2y1", vk.X_2[1][0]], ["X2y2", vk.X_2[1][1]], ["w1", vk.w], ["n", String(2 ** vk.power)], ["nPublic", String(vk.nPublic)]];
const bad = pairs.filter(([k, v]) => c(k) !== String(v)).map(([k]) => k);
check("verifier constants = spend.vkey.json (Qm..Qc, S1..S3, k1, k2, X_2, w, n, nPublic = 9)", bad.length === 0 && vk.nPublic === 9 && vk.protocol === "plonk", bad.join(","));

const failed = results.filter((x) => !x).length;
console.log(`\n${results.length - failed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);

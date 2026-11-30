// Records a Privacy Baskets deployment from Foundry's broadcast file.
//   node script/privacy-baskets/record-deployment.mjs [--broadcast <run-latest.json>] [--out <json>]
// Reads broadcast/DeployPrivacyBaskets.s.sol/4663/run-latest.json (transactions and receipts), writes
// deployments/robinhood-mainnet-privacy-baskets.json with every address, the deploy block taken from the L2 receipts
// (never block.number, which reads the L1 block on this chain), each transaction hash, and the git commit.
// Reads no key, sends nothing.
import { readFileSync, writeFileSync, existsSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { getAddress } from "viem";

const here = dirname(fileURLToPath(import.meta.url));
const contracts = join(here, "..", "..");
const arg = (name, def) => { const i = process.argv.indexOf(name); return i >= 0 ? process.argv[i + 1] : def; };
const broadcastPath = resolve(contracts, arg("--broadcast", "broadcast/DeployPrivacyBaskets.s.sol/4663/run-latest.json"));
const outPath = resolve(contracts, arg("--out", "deployments/robinhood-mainnet-privacy-baskets.json"));
const fail = (m) => { console.error(`refused: ${m}`); process.exit(1); };

if (!existsSync(broadcastPath)) fail(`${broadcastPath} not found (run the deploy with --broadcast first)`);
const run = JSON.parse(readFileSync(broadcastPath, "utf8"));
if (Number(run.chain) !== 4663) fail(`broadcast chain is ${run.chain}, expected 4663`);
const receipts = new Map((run.receipts ?? []).map((r) => [r.transactionHash.toLowerCase(), r]));
const txs = run.transactions ?? [];
if (!txs.length) fail("no transactions in the broadcast file");

const created = {};
const steps = [];
for (const t of txs) {
  const r = receipts.get(String(t.hash).toLowerCase());
  if (!r) fail(`no receipt for ${t.hash}; the broadcast did not finish`);
  if (r.status !== "0x1" && r.status !== 1 && r.status !== "1") fail(`transaction ${t.hash} failed on chain`);
  const block = Number(BigInt(r.blockNumber));
  steps.push({ hash: t.hash, block, kind: t.transactionType, contract: t.contractName ?? null, fn: t.function ?? null, address: t.contractAddress ?? null });
  if (t.transactionType === "CREATE" && t.contractName) (created[t.contractName] ??= []).push({ address: getAddress(t.contractAddress), block, hash: t.hash });
}
const reused = (name) => { const a = JSON.parse(readFileSync(new URL("../../deployments/robinhood-mainnet-privacy-baskets.addresses.json", import.meta.url), "utf8"))[name]; if (!/^0x[0-9a-fA-F]{40}$/.test(a ?? "")) fail(`no ${name} in the addresses file`); return a; };
const one = (name) => { const c = created[name]; if (!c || c.length !== 1) fail(`expected one ${name} creation, found ${c?.length ?? 0}`); return c[0]; };

// Baskets are created by the factory (an inner CREATE): read them from the script's own output file, cross-checked below.
const addrFile = resolve(contracts, "deployments/robinhood-mainnet-privacy-baskets.addresses.json");
const addrs = existsSync(addrFile) ? JSON.parse(readFileSync(addrFile, "utf8")) : null;
const vault = one("PrivacyVault");
if (addrs && addrs.PrivacyVault.toLowerCase() !== vault.address.toLowerCase()) fail("vault in the broadcast differs from the script output");
const baskets = (run.transactions ?? []).flatMap((t) => (t.additionalContracts ?? []).filter((a) => a.transactionType === "CREATE").map((a) => getAddress(a.address)));
if (addrs && addrs.baskets.length !== baskets.length) fail("basket count in the broadcast differs from the script output");

const blocks = steps.map((s) => s.block);
let gitCommit = "unknown";
try {
  gitCommit = execFileSync("git", ["rev-parse", "HEAD"], { cwd: contracts }).toString().trim();
  const dirty = execFileSync("git", ["status", "--porcelain", "--", "src", "script", "config", "circuits"], { cwd: contracts }).toString().trim();
  if (dirty) gitCommit += "-dirty";
} catch { /* not a git checkout */ }

const out = {
  chainId: 4663,
  // the hashers may be Calyx's existing ones (PB_HASHER2/3 at deploy): then they come from the addresses file
  PoseidonT3: created.PoseidonT3?.length ? one("PoseidonT3").address : reused("PoseidonT3"),
  PoseidonT4: created.PoseidonT4?.length ? one("PoseidonT4").address : reused("PoseidonT4"),
  SpendPlonkVerifier: one("SpendPlonkVerifier").address,
  CalyxFeeSink: one("CalyxFeeSink").address,
  PrivacyBasketFactory: one("PrivacyBasketFactory").address,
  PrivacyVault: vault.address,
  baskets,
  deployedAtBlock: Math.min(...blocks),
  lastBlock: Math.max(...blocks),
  transactions: steps,
  gitCommit,
  recordedAt: new Date().toISOString(),
};
writeFileSync(outPath, JSON.stringify(out, null, 2) + "\n");
console.log(`wrote ${outPath}`);
console.log(`vault ${out.PrivacyVault}, deploy block ${out.deployedAtBlock} (L2 receipt), ${steps.length} transactions, commit ${gitCommit}`);
if (gitCommit.endsWith("-dirty")) console.warn("warning: contracts had uncommitted changes when this was recorded");



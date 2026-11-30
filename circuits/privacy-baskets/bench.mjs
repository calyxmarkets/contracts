// Proving time of Spend(20) in Node: node circuits/privacy-baskets/bench.mjs [runs]
import * as snarkjs from "snarkjs";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { USDG_ID, commitmentOf, deriveKeys, det, npkOf, spendInput, tree, publicSignalsOf } from "./lib.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const wasm = join(here, "build", "spend_js", "spend.wasm");
const zkey = join(here, "build", "spend.zkey");
const vkey = JSON.parse(readFileSync(join(here, "build", "spend.vkey.json"), "utf8"));
const keys = deriveKeys(Buffer.alloc(32, 7));
const b0 = det("b0"), b1 = det("b1");
const leaves = [commitmentOf(npkOf(keys.mpk, b0), USDG_ID, 100_000_000n), commitmentOf(npkOf(keys.mpk, b1), USDG_ID, 5_000_000n)];
const t = tree(leaves);
const input = spendInput({
  keys, publicAsset: USDG_ID, t,
  inputs: [{ amount: 100_000_000n, blinding: b0, leafIndex: 0 }, { amount: 5_000_000n, blinding: b1, leafIndex: 1 }],
  outputs: [{ npk: det("o0"), amount: 79_000_000n }, { npk: det("o1"), amount: 900_000n }],
  publicAmount: 25_000_000n, fee: 100_000n, extHash: 12345n,
});
const runs = Number(process.argv[2] ?? 3);
for (let i = 0; i < runs; i++) {
  const t0 = performance.now();
  const { proof, publicSignals } = await snarkjs.plonk.fullProve(input, wasm, zkey);
  const t1 = performance.now();
  const ok = await snarkjs.plonk.verify(vkey, publicSignals, proof);
  console.log(`run ${i}: prove ${((t1 - t0) / 1000).toFixed(2)} s, verify ${ok}, signals match ${JSON.stringify(publicSignals) === JSON.stringify(publicSignalsOf(input))}`);
}
await globalThis.curve_bn128?.terminate?.();
process.exit(0);

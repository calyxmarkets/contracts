// Circuit tests of Spend(20) (01-invariants N-4..N-7): valid witnesses build, adversarial ones cannot.
// Run from `contracts` after build.mjs:  node --test circuits/privacy-baskets/spend.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import * as snarkjs from "snarkjs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { F, USDG_ID, commitmentOf, deriveKeys, det, npkOf, nullifierOf, spendInput, tree } from "./lib.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const wasm = join(here, "build", "spend_js", "spend.wasm");
const UNIT_ID = BigInt("0x82DcE515b19ca6C2b03060d7DA1a9670fc6EE074"); // any basket address

const keys = deriveKeys(Buffer.alloc(32, 7));
const other = deriveKeys(Buffer.alloc(32, 9));
const bU0 = det("u0"), bU1 = det("u1"), bX = det("x"), bO = det("other");
const leaves = [
  commitmentOf(npkOf(keys.mpk, bU0), USDG_ID, 100_000_000n), // 0: 100 USDG
  commitmentOf(npkOf(keys.mpk, bU1), USDG_ID, 5_000_000n), // 1: 5 USDG
  commitmentOf(npkOf(keys.mpk, bX), UNIT_ID, 10n ** 18n), // 2: 1 unit
  commitmentOf(npkOf(other.mpk, bO), USDG_ID, 1_000_000_000n), // 3: someone else's 1,000 USDG
];
const t = tree(leaves);
const o = (label, amount) => ({ npk: npkOf(keys.mpk, det(label)), amount });

async function builds(input) {
  try {
    await snarkjs.wtns.calculate(input, wasm, { type: "mem" });
    return true;
  } catch {
    return false;
  }
}

const buy = () =>
  spendInput({
    keys, publicAsset: USDG_ID, t, publicAmount: 25_000_000n, fee: 100_000n, extHash: 1n,
    inputs: [{ amount: 100_000_000n, blinding: bU0, leafIndex: 0 }, { amount: 5_000_000n, blinding: bU1, leafIndex: 1 }],
    outputs: [o("a", 79_900_000n), o("b", 0n)],
  });

const sell = (unitsChange = 75n * 10n ** 16n, usdgChange = 4_900_000n, fee = 100_000n) =>
  spendInput({
    keys, publicAsset: UNIT_ID, t, publicAmount: 25n * 10n ** 16n, fee, extHash: 2n,
    inputs: [{ amount: 10n ** 18n, blinding: bX, leafIndex: 2 }, { amount: 5_000_000n, blinding: bU1, leafIndex: 1 }],
    outputs: [o("c", unitsChange), o("d", usdgChange)],
  });

test("valid buy (USDG legs pooled) builds", async () => assert.equal(await builds(buy()), true));
test("valid sell (units leg + USDG fee leg) builds", async () => assert.equal(await builds(sell()), true));

test("N-4: creating USDG value fails", async () => {
  const i = buy();
  i.outAmount[0] = "79900001";
  i.commitmentOut[0] = commitmentOf(BigInt(i.outNpk[0]), USDG_ID, 79_900_001n).toString();
  assert.equal(await builds(i), false);
});

test("N-5: units leg must balance on its own (no paying units with USDG)", async () => {
  // take 0.01 unit too many out of the units leg, compensated by 1 USDG base unit less on the fee leg
  assert.equal(await builds(sell(74n * 10n ** 16n, 4_900_000n)), false);
  assert.equal(await builds(sell(75n * 10n ** 16n + 1n, 4_899_999n)), false);
});

test("N-5: with sameAsset 0, note 1 is USDG (a units note cannot sit in the fee leg)", async () => {
  const i = spendInput({
    keys, publicAsset: USDG_ID, t, publicAmount: 0n, fee: 0n, extHash: 3n,
    inputs: [{ amount: 0n, blinding: det("dummy") }, { amount: 10n ** 18n, blinding: bX, leafIndex: 2 }],
    outputs: [o("e", 10n ** 18n), o("f", 0n)],
  });
  assert.equal(await builds(i), false); // input 1 is recomputed as a USDG commitment: not in the tree
});

test("N-6: amounts above 2^96 fail (no field wrap)", async () => {
  const big = 1n << 96n;
  const i = spendInput({
    keys, publicAsset: USDG_ID, t, publicAmount: 0n, fee: 0n, extHash: 4n,
    inputs: [{ amount: 100_000_000n, blinding: bU0, leafIndex: 0 }, { amount: 0n, blinding: det("d2") }],
    outputs: [o("g", 100_000_000n + big), o("h", F - big)],
  });
  assert.equal(await builds(i), false);
});

test("N-7: spending someone else's note fails", async () => {
  const i = spendInput({
    keys, publicAsset: USDG_ID, t, publicAmount: 1_000_000_000n, fee: 0n, extHash: 5n,
    inputs: [{ amount: 1_000_000_000n, blinding: bO, leafIndex: 3 }, { amount: 0n, blinding: det("d3") }],
    outputs: [o("i", 0n), o("j", 0n)],
  });
  assert.equal(await builds(i), false);
});

test("N-7: a note not in the tree fails, a wrong nullifier fails, a wrong root fails", async () => {
  const i = buy();
  i.inAmount[0] = "100000001"; // a note that was never inserted
  assert.equal(await builds(i), false);
  const j = buy();
  j.nullifier[0] = nullifierOf(keys.nk, leaves[0], 1).toString();
  assert.equal(await builds(j), false);
  const k = buy();
  k.root = (BigInt(k.root) + 1n).toString();
  assert.equal(await builds(k), false);
});

test("public signals are bound: changing fee, amount or asset without the notes fails", async () => {
  for (const [f, v] of [["fee", "100001"], ["publicAmount", "25000001"], ["publicAsset", UNIT_ID.toString()]]) {
    const i = buy();
    i[f] = v;
    assert.equal(await builds(i), false, f);
  }
});

const bX2 = det("x2");
const leaves2 = [...leaves, commitmentOf(npkOf(keys.mpk, bX2), UNIT_ID, 2n * 10n ** 17n)]; // 4: 0.2 unit
const t2 = tree(leaves2);
const merge2 = (fee = 0n, outUnits = 12n * 10n ** 17n) =>
  spendInput({
    keys, publicAsset: UNIT_ID, t: t2, publicAmount: 0n, fee, extHash: 6n, sameAsset: true,
    inputs: [{ amount: 10n ** 18n, blinding: bX, leafIndex: 2 }, { amount: 2n * 10n ** 17n, blinding: bX2, leafIndex: 4 }],
    outputs: [o("m0", outUnits), o("m1", 0n)],
  });

test("sameAsset: two unit notes merge without a fee", async () => assert.equal(await builds(merge2()), true));
test("sameAsset: a units-only spend cannot pay a fee", async () => assert.equal(await builds(merge2(1n, 12n * 10n ** 17n - 1n)), false));
test("sameAsset: merging cannot create units", async () => assert.equal(await builds(merge2(0n, 12n * 10n ** 17n + 1n)), false));
test("sameAsset: a USDG note cannot be spent as units", async () => {
  const i = spendInput({
    keys, publicAsset: UNIT_ID, t: t2, publicAmount: 0n, fee: 0n, extHash: 7n, sameAsset: true,
    inputs: [{ amount: 10n ** 18n, blinding: bX, leafIndex: 2 }, { amount: 5_000_000n, blinding: bU1, leafIndex: 1 }],
    outputs: [o("m2", 10n ** 18n + 5_000_000n), o("m3", 0n)],
  });
  assert.equal(await builds(i), false);
});
test("sameAsset must be a bit", async () => {
  const i = merge2();
  i.sameAsset = "2";
  assert.equal(await builds(i), false);
});

test.after(async () => {
  await globalThis.curve_bn128?.terminate?.();
});

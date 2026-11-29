// JoinSplit(32) circuit tests: valid witnesses for every operation shape, and adversarial witnesses that must not be
// buildable (02-formats.md s5, invariants N-4, N-5, N-6). Run from the contracts folder after build.mjs:
//   node --test circuits/shield-pool/joinsplit.test.mjs
// Every intermediate signal of this circuit is fixed by `<==` from the inputs (the only `<--` hints are circomlib's
// Num2Bits bits and IsZero inverse, both fully constrained), so "the witness calculator refuses the input" is the same
// as "no witness satisfies the constraints for these public signals". Valid witnesses are also checked against the
// r1cs, and a few are proven and verified with the real zkey, including the public-signal order.
import { test } from "node:test";
import assert from "node:assert/strict";
import { join, dirname, resolve } from "node:path";
import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import * as snarkjs from "snarkjs";
import * as L from "./lib.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const B = join(here, "build");
const WASM = join(B, "joinsplit_js", "joinsplit.wasm");
const R1CS = join(B, "joinsplit.r1cs");
// Groth16 (SPEC 2.1.0): G16_DIR, by default the final key that ceremony.mjs finalize puts in circuits/shield-pool/keys.
const G16 = resolve(process.env.G16_DIR ?? join(here, "keys"));
const G16_ZKEY = join(G16, "joinsplit.zkey");
const G16_VKEY = join(G16, "joinsplit.vkey.json");
// PLONK fallback (SPEC 2.0.0), only when build.mjs --plonk ran.
const PLONK_ZKEY = join(B, "plonk", "joinsplit.zkey");
const PLONK_VKEY = join(B, "plonk", "joinsplit.vkey.json");

const USDG = L.assetIdOf("0x5fc5360D0400a0Fd4f2af552ADD042D716F1d168");
const WETH = L.assetIdOf("0x0Bd7D308f8E1639FAb988df18A8011f41EAcAD73");
const MAX = (1n << 96n) - 1n;

const alice = L.deriveKeys(Buffer.alloc(32, 0xa1));
const bob = L.deriveKeys(Buffer.alloc(32, 0xb0));

// Tree: alice USDG 100 @0, alice USDG 50 @1, alice WETH 3e18 @2, bob USDG 70 @3, alice USDG 2^96-1 @4,
// alice USDG 2^96 @5 (out of range on purpose: a leaf the pool could never create, used to test the range check).
const notes = [
  { owner: alice, asset: USDG, amount: 100n, blinding: L.det("n0") },
  { owner: alice, asset: USDG, amount: 50n, blinding: L.det("n1") },
  { owner: alice, asset: WETH, amount: 3n * 10n ** 18n, blinding: L.det("n2") },
  { owner: bob, asset: USDG, amount: 70n, blinding: L.det("n3") },
  { owner: alice, asset: USDG, amount: MAX, blinding: L.det("n4") },
  { owner: alice, asset: USDG, amount: 1n << 96n, blinding: L.det("n5") },
];
const leaves = notes.map((n) => L.commitmentOf(L.npkOf(n.owner.mpk, n.blinding), n.asset, n.amount));
const t = L.tree(leaves);
const tOld = L.tree(leaves.slice(0, 1));

const real = (i) => ({ amount: notes[i].amount, blinding: notes[i].blinding, leafIndex: i });
const dummy = (label) => ({ amount: 0n, blinding: L.det(`dummy-${label}`) });
const out = (keys, label, amount) => ({ npk: L.npkOf(keys.mpk, L.det(`out-${label}`)), amount });
const EXT = L.det("ext") >> 3n;

const base = (o) =>
  L.joinSplitInput({ keys: alice, asset: USDG, publicAsset: 0n, publicAmount: 0n, extHash: EXT, t, ...o });

async function witness(input) {
  const wtns = { type: "mem" };
  await snarkjs.wtns.calculate(input, WASM, wtns);
  return wtns;
}

async function accepts(input) {
  const wtns = await witness(input);
  assert.equal(await snarkjs.wtns.check(R1CS, wtns, undefined), true, "witness does not satisfy the r1cs");
  return wtns;
}

async function rejects(input) {
  await assert.rejects(witness(input), /Assert Failed|Error in template|Not all inputs/);
}

// ------------------------------------------------------------------------------------------------ valid

const transfer = () => base({ inputs: [real(0), real(1)], outputs: [out(bob, "t0", 120n), out(alice, "t1", 30n)] });
const withdraw = () =>
  base({
    inputs: [real(0), dummy("w")],
    outputs: [out(alice, "w0", 40n), out(alice, "w1", 0n)],
    publicAsset: USDG,
    publicAmount: 60n,
  });
const order = () =>
  L.joinSplitInput({
    keys: alice,
    asset: WETH,
    inputs: [dummy("o"), real(2)],
    outputs: [out(alice, "o0", 10n ** 18n), out(alice, "o1", 0n)],
    publicAsset: WETH,
    publicAmount: 2n * 10n ** 18n,
    extHash: EXT,
    t,
  });

test("transfer, two real inputs, asset hidden (publicAmount 0, publicAsset 0)", async () => {
  await accepts(transfer());
});

test("transfer with a relayer fee: publicAsset is the asset", async () => {
  await accepts(base({ inputs: [real(0), real(1)], outputs: [out(bob, "f0", 149n), out(alice, "f1", 0n)], publicAsset: USDG, publicAmount: 1n }));
});

test("withdraw, one real input and one dummy", async () => {
  await accepts(withdraw());
});

test("order, WETH note in the second slot", async () => {
  await accepts(order());
});

test("publicAmount 0 with any publicAsset is allowed by the circuit (the pool requires 0)", async () => {
  await accepts(base({ inputs: [real(0), real(1)], outputs: [out(bob, "p0", 150n), out(alice, "p1", 0n)], publicAsset: WETH }));
});

test("two dummy inputs and zero outputs", async () => {
  await accepts(base({ inputs: [dummy("a"), dummy("b")], outputs: [out(alice, "z0", 0n), out(alice, "z1", 0n)] }));
});

test("amounts at the top of the range (2^96 - 1)", async () => {
  await accepts(
    base({ inputs: [real(4), dummy("m")], outputs: [out(alice, "m0", 0n), out(alice, "m1", 0n)], publicAsset: USDG, publicAmount: MAX }),
  );
  await accepts(base({ inputs: [real(4), dummy("m2")], outputs: [out(bob, "m3", MAX), out(alice, "m4", 0n)] }));
});

test("bob spends his own note under the same root", async () => {
  await accepts(
    L.joinSplitInput({
      keys: bob, asset: USDG, inputs: [real(3), dummy("b")], outputs: [out(alice, "b0", 70n), out(bob, "b1", 0n)],
      publicAsset: 0n, publicAmount: 0n, extHash: EXT, t,
    }),
  );
});

test("an old root still in the history proves an older note", async () => {
  await accepts(
    L.joinSplitInput({
      keys: alice, asset: USDG, inputs: [real(0), dummy("old")], outputs: [out(alice, "old0", 100n), out(alice, "old1", 0n)],
      publicAsset: 0n, publicAmount: 0n, extHash: EXT, t: tOld,
    }),
  );
});

// ------------------------------------------------------------------------------------------------ value creation

test("value creation: outputs exceed inputs", async () => {
  await rejects(base({ inputs: [real(0), real(1)], outputs: [out(bob, "v0", 121n), out(alice, "v1", 30n)] }));
});

test("value creation: publicAmount exceeds inputs minus outputs", async () => {
  await rejects(base({ inputs: [real(0), dummy("v")], outputs: [out(alice, "v2", 40n), out(alice, "v3", 0n)], publicAsset: USDG, publicAmount: 61n }));
});

test("value creation through field wrap: a negative output (F - 1)", async () => {
  // 100 + 50 = (151) + (F - 1) mod F holds; only the range check stops it.
  await rejects(base({ inputs: [real(0), real(1)], outputs: [out(bob, "w0", 151n), out(alice, "w1", L.F - 1n)] }));
});

test("value creation through field wrap: a negative publicAmount", async () => {
  await rejects(base({ inputs: [real(0), dummy("np")], outputs: [out(bob, "np0", 101n), out(alice, "np1", 0n)], publicAsset: USDG, publicAmount: L.F - 1n }));
});

test("value creation: a dummy input with amount > 0 that is not in the tree", async () => {
  await rejects(base({ inputs: [real(0), { amount: 10n, blinding: L.det("fake") }], outputs: [out(alice, "d0", 110n), out(alice, "d1", 0n)] }));
});

// ------------------------------------------------------------------------------------------------ range

test("out of range: output amount 2^96", async () => {
  await rejects(base({ inputs: [real(4), real(0)], outputs: [out(bob, "r0", 1n << 96n), out(alice, "r1", 99n)] }));
});

test("out of range: publicAmount 2^96", async () => {
  await rejects(base({ inputs: [real(4), real(0)], outputs: [out(bob, "r2", 99n), out(alice, "r3", 0n)], publicAsset: USDG, publicAmount: 1n << 96n }));
});

test("out of range: input note of 2^96 even though it is a leaf", async () => {
  await rejects(base({ inputs: [real(5), dummy("r")], outputs: [out(alice, "r4", 1n << 96n), out(alice, "r5", 0n)] }));
});

// ------------------------------------------------------------------------------------------------ asset

test("wrong asset: spending a USDG note as WETH", async () => {
  await rejects(
    L.joinSplitInput({
      keys: alice, asset: WETH, inputs: [real(0), dummy("wa")], outputs: [out(alice, "wa0", 100n), out(alice, "wa1", 0n)],
      publicAsset: 0n, publicAmount: 0n, extHash: EXT, t,
    }),
  );
});

test("asset mixing: a USDG and a WETH note in one proof (either asset)", async () => {
  for (const asset of [USDG, WETH])
    await rejects(
      L.joinSplitInput({
        keys: alice, asset, inputs: [real(0), real(2)], outputs: [out(alice, "mx0", 100n), out(alice, "mx1", 3n * 10n ** 18n)],
        publicAsset: 0n, publicAmount: 0n, extHash: EXT, t,
      }),
    );
});

test("asset mixing: an output commitment with a different asset", async () => {
  const input = transfer();
  input.commitmentOut[0] = L.commitmentOf(BigInt(input.outNpk[0]), WETH, 120n).toString();
  await rejects(input);
});

test("publicAsset differs from the asset while publicAmount > 0", async () => {
  const input = withdraw();
  input.publicAsset = WETH.toString();
  await rejects(input);
});

test("publicAsset hidden (0) while publicAmount > 0", async () => {
  const input = withdraw();
  input.publicAsset = "0";
  await rejects(input);
});

// ------------------------------------------------------------------------------------------------ root, owner, nullifier

test("wrong root: a root that is not this note's tree", async () => {
  // Note 1 is not under tOld (one leaf): its path in the current tree does not lead to the old root.
  const input2 = base({ inputs: [real(1), dummy("wr")], outputs: [out(alice, "wr0", 50n), out(alice, "wr1", 0n)] });
  input2.root = tOld.root.toString();
  await rejects(input2);
  const input3 = withdraw();
  input3.root = L.det("random-root").toString();
  await rejects(input3);
});

test("wrong owner: bob's keys on alice's note", async () => {
  await rejects(
    L.joinSplitInput({
      keys: bob, asset: USDG, inputs: [real(0), dummy("wo")], outputs: [out(bob, "wo0", 100n), out(bob, "wo1", 0n)],
      publicAsset: 0n, publicAmount: 0n, extHash: EXT, t,
    }),
  );
});

test("wrong owner: alice's nk with another ask (a viewing key cannot spend)", async () => {
  const viewer = { ...alice, ask: L.det("guess") };
  await rejects(
    L.joinSplitInput({
      keys: viewer, asset: USDG, inputs: [real(0), dummy("vk")], outputs: [out(bob, "vk0", 100n), out(bob, "vk1", 0n)],
      publicAsset: 0n, publicAmount: 0n, extHash: EXT, t,
    }),
  );
});

test("wrong owner: alice's ask with another nk", async () => {
  const k = { ...alice, nk: L.det("other-nk") };
  k.mpk = alice.mpk; // the prover claims alice's mpk for the npk, but the circuit derives mpk from ask and nk
  const input = L.joinSplitInput({
    keys: k, asset: USDG, inputs: [real(0), dummy("nk")], outputs: [out(bob, "nk0", 100n), out(bob, "nk1", 0n)],
    publicAsset: 0n, publicAmount: 0n, extHash: EXT, t,
  });
  await rejects(input);
});

test("wrong nullifier: any other value for nullifier[0] or nullifier[1]", async () => {
  for (const i of [0, 1]) {
    const input = transfer();
    input.nullifier[i] = (BigInt(input.nullifier[i]) + 1n).toString();
    await rejects(input);
  }
});

test("wrong nullifier: computed with another nk or leaf index", async () => {
  const input = transfer();
  const c = leaves[0];
  input.nullifier[0] = L.nullifierOf(bob.nk, c, 0).toString();
  await rejects(input);
  const input2 = transfer();
  input2.nullifier[0] = L.nullifierOf(alice.nk, c, 1).toString();
  await rejects(input2);
});

test("double spend: a second nullifier for the same note needs another leaf index, and the path breaks", async () => {
  // Path bits of leaf 0 with index bit 0 flipped: the nullifier would differ, but the root no longer matches.
  const input = base({ inputs: [real(0), dummy("ds")], outputs: [out(alice, "ds0", 100n), out(alice, "ds1", 0n)] });
  input.inPathIndices[0][0] = "1";
  input.nullifier[0] = L.nullifierOf(alice.nk, leaves[0], 1).toString();
  await rejects(input);
  // Same index bits but a high bit set (index 2^31): same tree position cannot be reached either.
  const input2 = base({ inputs: [real(0), dummy("ds2")], outputs: [out(alice, "ds2", 100n), out(alice, "ds3", 0n)] });
  input2.inPathIndices[0][31] = "1";
  input2.nullifier[0] = L.nullifierOf(alice.nk, leaves[0], 1n << 31n).toString();
  await rejects(input2);
});

test("double spend inside one proof gives equal nullifiers (the pool rejects them, N-2)", async () => {
  const input = base({ inputs: [real(0), real(0)], outputs: [out(alice, "dd0", 200n), out(alice, "dd1", 0n)] });
  await accepts(input);
  assert.equal(input.nullifier[0], input.nullifier[1]);
});

test("a non-boolean path index", async () => {
  const input = withdraw();
  input.inPathIndices[0][3] = "2";
  await rejects(input);
});

test("output commitment that does not match outNpk and outAmount", async () => {
  const input = transfer();
  input.commitmentOut[1] = L.commitmentOf(BigInt(input.outNpk[1]), USDG, 31n).toString();
  await rejects(input);
});

// ------------------------------------------------------------------------------------------------ proofs

test("PLONK fallback: pubSignals order, verify, every public signal bound", { skip: !existsSync(PLONK_ZKEY) && "build.mjs --plonk not run" }, async () => {
  const VKEY = JSON.parse(readFileSync(PLONK_VKEY, "utf8"));
  for (const input of [transfer(), withdraw()]) {
    const wtns = await accepts(input);
    const { proof, publicSignals } = await snarkjs.plonk.prove(PLONK_ZKEY, wtns);
    assert.deepEqual(publicSignals, L.publicSignalsOf(input));
    assert.equal(await snarkjs.plonk.verify(VKEY, publicSignals, proof), true);
    for (let i = 0; i < 8; i++) {
      const bad = [...publicSignals];
      bad[i] = (BigInt(bad[i]) + 1n).toString();
      assert.equal(await snarkjs.plonk.verify(VKEY, bad, proof), false, `signal ${i} not bound`);
    }
  }
});

test("Groth16 proofs: pubSignals order, verify, every public signal bound, 24-word packing", { skip: !existsSync(G16_ZKEY) && `no Groth16 key in ${G16}` }, async () => {
  const vkey = JSON.parse(readFileSync(G16_VKEY, "utf8"));
  for (const input of [transfer(), withdraw(), order()]) {
    const wtns = await accepts(input);
    const { proof, publicSignals } = await snarkjs.groth16.prove(G16_ZKEY, wtns);
    assert.deepEqual(publicSignals, L.publicSignalsOf(input));
    assert.equal(await snarkjs.groth16.verify(vkey, publicSignals, proof), true);
    const [a, b, c] = JSON.parse(`[${await snarkjs.groth16.exportSolidityCallData(proof, publicSignals)}]`);
    const words = L.groth16Words(proof);
    assert.equal(words.length, 24);
    assert.deepEqual(words.slice(0, 8), [...a, ...b[0], ...b[1], ...c].map((x) => BigInt(x).toString()));
    assert.ok(words.slice(8).every((w) => w === "0"));
    for (let i = 0; i < 8; i++) {
      const bad = [...publicSignals];
      bad[i] = (BigInt(bad[i]) + 1n).toString();
      assert.equal(await snarkjs.groth16.verify(vkey, bad, proof), false, `signal ${i} not bound`);
    }
  }
});

test.after(() => globalThis.curve_bn128?.terminate?.());

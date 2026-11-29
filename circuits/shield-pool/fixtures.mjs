// Builds test/fixtures/shield-pool.json (02-formats.md s8): a seed and its keys, two deposits, and one real proof each
// for a transfer, a withdraw and an order, with their public signals and extHash arguments. Run from the contracts
// folder after build.mjs:
//   node circuits/shield-pool/fixtures.mjs            Groth16 (SPEC 2.1.0) -> test/fixtures/shield-pool.json
//   node circuits/shield-pool/fixtures.mjs --plonk    PLONK fallback (build.mjs --plonk) -> test/fixtures/shield-pool-plonk.json
// The Groth16 key is read from G16_DIR (a folder with joinsplit.zkey and joinsplit.vkey.json), by default
// circuits/shield-pool/keys where ceremony.mjs finalize puts the final key. Proof words: 02-formats.md s5.
// Keys, notes, ciphertexts, roots and extHash are deterministic; PLONK proofs carry fresh randomness, so only the proof
// words change between runs.
//
// The proofs chain, so one test can replay them in order on a fresh pool at POOL on CHAIN_ID:
//   deposit 0 (USDG, leaf 0), deposit 1 (WETH, leaf 1)                      root = roots.afterDeposits
//   transfer: spends leaf 0, inserts leaf 2 (to the recipient) and leaf 3 (change)   proves against afterDeposits
//   withdraw: spends leaf 3 (the transfer's change), inserts leaves 4 and 5          proves against afterTransfer
//   order:    spends leaf 1, inserts leaves 6 and 7                                  proves against afterDeposits
// Transfer and order also work alone right after the two deposits (their root is the post-deposit root).
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { createHash } from "node:crypto";
import * as snarkjs from "snarkjs";
import { keccak256, toBytes, getAddress } from "viem";
import * as L from "./lib.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const contracts = join(here, "..", "..");
const B = join(here, "build");
const SYSTEM = process.argv.includes("--plonk") ? "plonk" : "groth16";
const KEYS = SYSTEM === "plonk" ? join(B, "plonk") : resolve(process.env.G16_DIR ?? join(contracts, "circuits", "shield-pool", "keys"));
const WASM = join(B, "joinsplit_js", "joinsplit.wasm");
const ZKEY = join(KEYS, "joinsplit.zkey");
const VKEY = JSON.parse(readFileSync(join(KEYS, "joinsplit.vkey.json"), "utf8"));
const OUT = SYSTEM === "plonk" ? "shield-pool-plonk.json" : "shield-pool.json";

// Fixed test environment. CalyxShieldPool.t.sol deploys (or etches) the pool and the two mock tokens at these addresses;
// commitments use assetId = uint160(token), so the token addresses are part of every commitment below.
const CHAIN_ID = 31337;
const POOL = getAddress("0x00000000000000000000000000000000005e1d02");
const USDG = getAddress("0x0000000000000000000000000000000000005d06");
const WETH = getAddress("0x0000000000000000000000000000000000057e70");
const RECIPIENT = getAddress("0x000000000000000000000000000000000000a11c");
const RELAYER = getAddress("0x000000000000000000000000000000000000beef");
const ZERO = getAddress("0x0000000000000000000000000000000000000000");

const seed = Buffer.from(keccak256(toBytes("calyx-shield-pool/fixture/seed")).slice(2), "hex");
const seedBob = Buffer.from(keccak256(toBytes("calyx-shield-pool/fixture/seed-recipient")).slice(2), "hex");
const me = L.deriveKeys(seed);
const bob = L.deriveKeys(seedBob);

const s = (x) => BigInt(x).toString();
const hex = (b) => L.bytesToHex(b);

// Notes. Every note carries a ciphertext for its owner's VPK (dummy outputs too, as the app does).
function makeNote(owner, label, asset, amount) {
  const blinding = L.det(`fixture/${label}/blinding`);
  const npk = L.npkOf(owner.mpk, blinding);
  const commitment = L.commitmentOf(npk, BigInt(asset), amount);
  const ciphertext = L.encrypt(L.plaintextOf({ assetId: BigInt(asset), amount, blinding }), owner.VPK, L.detScalar(`fixture/${label}/esk`));
  return { owner, label, asset, amount, blinding, npk, commitment, ciphertext };
}

const leaves = [];
const append = (note) => {
  note.leafIndex = leaves.length;
  leaves.push(note);
  return note;
};

const dep0 = append(makeNote(me, "deposit0", USDG, 1_000_000_000n)); // 1,000 USDG (6 decimals)
const dep1 = append(makeNote(me, "deposit1", WETH, 2n * 10n ** 18n)); // 2 Ethereum as WETH
const afterDeposits = L.tree(leaves.map((n) => n.commitment));

async function prove({ asset, inputs, outputs, publicAsset, publicAmount, extHash, t }) {
  const input = L.joinSplitInput({
    keys: me,
    asset: BigInt(asset),
    inputs: inputs.map((n) => (n.leafIndex === undefined ? n : { amount: n.amount, blinding: n.blinding, leafIndex: n.leafIndex })),
    outputs: outputs.map((o) => ({ npk: o.npk, amount: o.amount })),
    publicAsset: BigInt(publicAsset),
    publicAmount,
    extHash,
    t,
  });
  const { proof, publicSignals } = await snarkjs[SYSTEM].fullProve(input, WASM, ZKEY);
  if (JSON.stringify(publicSignals) !== JSON.stringify(L.publicSignalsOf(input))) throw new Error("pubSignals order");
  if (!(await snarkjs[SYSTEM].verify(VKEY, publicSignals, proof))) throw new Error("proof does not verify");
  let words;
  let pubs;
  if (SYSTEM === "groth16") {
    const [a, b, c, p] = JSON.parse(`[${await snarkjs.groth16.exportSolidityCallData(proof, publicSignals)}]`);
    words = L.groth16Words(proof);
    if (JSON.stringify([...a, ...b[0], ...b[1], ...c].map((x) => BigInt(x).toString())) !== JSON.stringify(words.slice(0, 8)))
      throw new Error("groth16Words differs from snarkjs calldata");
    pubs = p;
  } else {
    const calldata = await snarkjs.plonk.exportSolidityCallData(proof, publicSignals);
    [words, pubs] = JSON.parse(`[${calldata.replace("][", "],[")}]`);
  }
  if (words.length !== 24 || pubs.length !== 8) throw new Error("calldata shape");
  return {
    proof: words.map(s),
    publicSignals: pubs.map(s),
    spend: {
      root: s(input.root),
      nullifiers: input.nullifier,
      commitments: input.commitmentOut,
      publicAsset: input.publicAsset,
      publicAmount: input.publicAmount,
    },
  };
}

const noteJson = (n) => ({
  owner: n.owner === me ? "self" : "recipient",
  token: n.asset,
  amount: s(n.amount),
  blinding: s(n.blinding),
  npk: s(n.npk),
  commitment: s(n.commitment),
  leafIndex: n.leafIndex,
  ciphertext: hex(n.ciphertext),
});
const dummyIn = (label) => ({ amount: 0n, blinding: L.det(`fixture/${label}/dummy-in`) });

// ---------------------------------------------------------------------------------------------------- transfer
const tOut0 = makeNote(bob, "transfer/out0", USDG, 300_000_000n);
const tOut1 = makeNote(me, "transfer/out1", USDG, 700_000_000n);
const tDummy = dummyIn("transfer");
const tArgs = { relayer: ZERO, fee: 0n };
const tExt = L.extHashTransfer({ chainId: CHAIN_ID, pool: POOL, ...tArgs, ct0: tOut0.ciphertext, ct1: tOut1.ciphertext });
const transfer = await prove({
  asset: USDG, inputs: [dep0, tDummy], outputs: [tOut0, tOut1], publicAsset: 0n, publicAmount: 0n, extHash: tExt, t: afterDeposits,
});
append(tOut0);
append(tOut1);
const afterTransfer = L.tree(leaves.map((n) => n.commitment));

// ---------------------------------------------------------------------------------------------------- withdraw
const wArgs = { recipient: RECIPIENT, unwrap: false, amount: 400_000_000n, relayer: RELAYER, fee: 1_000_000n };
const wOut0 = makeNote(me, "withdraw/out0", USDG, 299_000_000n);
const wOut1 = makeNote(me, "withdraw/out1", USDG, 0n);
const wExt = L.extHashWithdraw({ chainId: CHAIN_ID, pool: POOL, ...wArgs, ct0: wOut0.ciphertext, ct1: wOut1.ciphertext });
const withdraw = await prove({
  asset: USDG, inputs: [tOut1, dummyIn("withdraw")], outputs: [wOut0, wOut1], publicAsset: USDG,
  publicAmount: wArgs.amount + wArgs.fee, extHash: wExt, t: afterTransfer,
});
append(wOut0);
append(wOut1);

// ---------------------------------------------------------------------------------------------------- order
// Pair 0 is (WETH, USDG); a WETH input is direction 0 and receives USDG.
const outBlinding = L.det("fixture/order/npkOut-blinding");
const amountIn = 10n ** 18n;
const oArgs = { pairId: 0n, npkOut: L.npkOf(me.mpk, outBlinding), relayer: ZERO, fee: 0n };
const memo = L.encrypt(
  L.plaintextOf({ kind: 1, assetId: BigInt(USDG), amount: amountIn, blinding: outBlinding }),
  me.VPK,
  L.detScalar("fixture/order/memo-esk"),
);
const oOut0 = makeNote(me, "order/out0", WETH, 10n ** 18n);
const oOut1 = makeNote(me, "order/out1", WETH, 0n);
const oExt = L.extHashOrder({ chainId: CHAIN_ID, pool: POOL, ...oArgs, memo, ct0: oOut0.ciphertext, ct1: oOut1.ciphertext });
const order = await prove({
  asset: WETH, inputs: [dep1, dummyIn("order")], outputs: [oOut0, oOut1], publicAsset: WETH, publicAmount: amountIn + oArgs.fee,
  extHash: oExt, t: afterDeposits,
});
append(oOut0);
append(oOut1);

// ---------------------------------------------------------------------------------------------------- vectors
const a = L.det("vector/a");
const b = L.det("vector/b");
const c = L.det("vector/c");

const fixture = {
  specVersion: L.SPEC_VERSION,
  proofSystem: SYSTEM,
  zkeySha256: createHash("sha256").update(readFileSync(ZKEY)).digest("hex"),
  note: "Generated by contracts/circuits/shield-pool/fixtures.mjs. Do not edit by hand.",
  env: { chainId: CHAIN_ID, pool: POOL, usdg: USDG, weth: WETH, recipient: RECIPIENT, relayer: RELAYER },
  constants: {
    field: s(L.F),
    zeroValue: s(L.ZERO_VALUE),
    emptyRoot: s(L.zeros()[L.LEVELS]),
    extDomain: L.EXT_DOMAIN,
  },
  vectors: {
    poseidon1: { inputs: [s(a)], out: s(L.poseidon([a])) },
    poseidon2: { inputs: [s(a), s(b)], out: s(L.poseidon([a, b])) },
    poseidon3: { inputs: [s(a), s(b), s(c)], out: s(L.poseidon([a, b, c])) },
  },
  keys: {
    seed: hex(seed),
    ask: s(me.ask), nk: s(me.nk), vsk: s(me.vsk), ak: s(me.ak), mpk: s(me.mpk),
    VPK: [s(me.VPK[0]), s(me.VPK[1])], VPKPacked: hex(L.packPoint(me.VPK)),
    address: L.shieldedAddress(me),
  },
  recipientKeys: {
    seed: hex(seedBob), mpk: s(bob.mpk), vsk: s(bob.vsk), VPK: [s(bob.VPK[0]), s(bob.VPK[1])], address: L.shieldedAddress(bob),
  },
  deposits: [noteJson(dep0), noteJson(dep1)],
  roots: {
    afterDeposits: s(afterDeposits.root),
    afterTransfer: s(afterTransfer.root),
    afterAll: s(L.tree(leaves.map((n) => n.commitment)).root),
  },
  transfer: {
    ...transfer,
    args: { relayer: tArgs.relayer, fee: s(tArgs.fee) },
    ciphertexts: [hex(tOut0.ciphertext), hex(tOut1.ciphertext)],
    extHash: s(tExt),
    spends: [dep0.leafIndex],
    outputs: [noteJson(tOut0), noteJson(tOut1)],
  },
  withdraw: {
    ...withdraw,
    args: { recipient: wArgs.recipient, unwrap: wArgs.unwrap, amount: s(wArgs.amount), relayer: wArgs.relayer, fee: s(wArgs.fee) },
    ciphertexts: [hex(wOut0.ciphertext), hex(wOut1.ciphertext)],
    extHash: s(wExt),
    spends: [tOut1.leafIndex],
    outputs: [noteJson(wOut0), noteJson(wOut1)],
  },
  order: {
    ...order,
    args: { pairId: s(oArgs.pairId), npkOut: s(oArgs.npkOut), relayer: oArgs.relayer, fee: s(oArgs.fee) },
    amountIn: s(amountIn),
    npkOutBlinding: s(outBlinding),
    memo: hex(memo),
    ciphertexts: [hex(oOut0.ciphertext), hex(oOut1.ciphertext)],
    extHash: s(oExt),
    spends: [dep1.leafIndex],
    outputs: [noteJson(oOut0), noteJson(oOut1)],
  },
};

mkdirSync(join(contracts, "test", "fixtures"), { recursive: true });
writeFileSync(join(contracts, "test", "fixtures", OUT), JSON.stringify(fixture, null, 2) + "\n");
console.log("roots", fixture.roots);
await globalThis.curve_bn128?.terminate?.();
process.exit(0);

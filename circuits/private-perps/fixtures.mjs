// Builds test/fixtures/private-perps.json: one complete, chained Private Perps lifecycle with real Groth16 proofs, for
// test/private-perps/PrivatePerpsProofs.t.sol to replay on a contract deployed at PERPS on CHAIN_ID. Run from the
// contracts folder:
//   node circuits/private-perps/fixtures.mjs
// JoinSplit proofs use the Shield ceremony key (circuits/shield-pool/keys, the key the live Shield verifier checks); the
// perps proofs use the final Private Perps keys in circuits/private-perps/keys (CEREMONY.md).
//
// Timeline (genesis T0, market 0 with 30 s batches; the test warps to each time):
//   T0       LP adds 100,000 USDG; market 0 listed (price 200.00)
//   T0+1     deposit 1,000 USDG                                         leaf 0
//   T0+2     open A: long 500 notional, 100 collateral (5x)             change leaf 1, order A held
//   T0+3     open B: long 1,000 notional, 52 collateral (~19.5x)        change leaf 2, order B held
//   T0+4     open C: short 300 notional, 60 collateral                  change leaf 3, order C held
//   T0+5     open D: long limit 200.00, 200 notional, 50 collateral,    change leaf 4, order D held
//            stop-loss 189.00 set at entry
//   T0+31    settle 1 at 200.00: OPEN A, OPEN B, REFUND C, OPEN D        positions A 5, B 6, refund C 7, position D 8
//   T0+40    close request for A (market close)                         tag A spent
//   T0+90    price 188.00
//   T0+91    settle 2 at 188.00: CLOSE A, LIQUIDATE B (leaf 6),          payout A leaf 9, payout D leaf 10
//            TRIGGER D (its stop-loss, leaf 8)
//   T0+100   withdraw 500 USDG from leaf 4 to RECIPIENT, 1 USDG fee     change leaf 11, dummy leaf 12
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import * as snarkjs from "snarkjs";
import { keccak256, toBytes, getAddress } from "viem";
import * as L from "./lib.mjs";

const S = L.S;
const here = dirname(fileURLToPath(import.meta.url));
const contracts = join(here, "..", "..");
const PB = join(here, "build");
const PK = resolve(process.env.PP_KEYS_DIR ?? join(here, "keys"));
const JS_DIR = resolve(process.env.G16_JS_DIR ?? join(contracts, "circuits", "shield-pool", "keys"));
const JS_WASM = join(JS_DIR, "joinsplit.wasm");

const CHAIN_ID = 31337;
const PERPS = getAddress("0x00000000000000000000000000000000000fe7f5");
const USDG = getAddress("0x0000000000000000000000000000000000005d06");
const RELAYER = getAddress("0x000000000000000000000000000000000000beef");
const RECIPIENT = getAddress("0x000000000000000000000000000000000000a11c");
const T0 = 1_800_000_000;
const MARKET = 0n;
const P1 = 200_00000000n;
const P2 = 188_00000000n;
const LP = 100_000_000_000n; // 100,000 USDG
const FUNDING_K = 27_777_777_777n;
const PARAMS = { maxLeverage: 20n, openFeeBps: 6n, closeFeeBps: 6n, maintBps: 100n, execFee: 100_000n, batchSeconds: 30, maxOracleAge: 3600, maxOiPerSide: 1_000_000_000_000n };
const RELAY_FEE = 500_000n; // 0.5 USDG per open

const seed = (l) => Buffer.from(keccak256(toBytes(`calyx-private-perps/fixture/${l}`)).slice(2), "hex");
const me = S.deriveKeys(seed("trader"));
const op = S.deriveKeys(seed("operator"));
const s = (x) => BigInt(x).toString();
const hex = (b) => S.bytesToHex(b);

const leaves = [];
const append = (commitment) => leaves.push(BigInt(commitment)) - 1;
const treeNow = () => S.tree(leaves);

function note(label, amount) {
  const blinding = L.det(`${label}/blinding`);
  const npk = S.npkOf(me.mpk, blinding);
  const commitment = S.commitmentOf(npk, BigInt(USDG), amount);
  const ciphertext = S.encrypt(S.plaintextOf({ assetId: BigInt(USDG), amount, blinding }), me.VPK, L.detScalar(`${label}/esk`));
  return { label, amount, blinding, npk, commitment, ciphertext };
}

async function proveJoinSplit({ inputs, outputs, publicAmount, extHash }) {
  const t = treeNow();
  const input = S.joinSplitInput({
    keys: me,
    asset: BigInt(USDG),
    inputs,
    outputs,
    publicAsset: BigInt(USDG),
    publicAmount,
    extHash,
    t,
  });
  const { proof, publicSignals } = await snarkjs.groth16.fullProve(input, JS_WASM, join(JS_DIR, "joinsplit.zkey"));
  const vkey = JSON.parse(readFileSync(join(JS_DIR, "joinsplit.vkey.json"), "utf8"));
  if (!(await snarkjs.groth16.verify(vkey, publicSignals, proof))) throw new Error("joinsplit proof does not verify");
  return {
    proof: [...L.groth16Words(proof), ...Array(16).fill("0")],
    root: input.root,
    nullifiers: input.nullifier,
    commitments: input.commitmentOut,
    publicAsset: input.publicAsset,
    publicAmount: input.publicAmount,
  };
}

async function proveBatch(params, slots) {
  const b = L.batchInput(params, slots);
  const { proof, publicSignals } = await snarkjs.groth16.fullProve(b.input, join(PK, "perp_batch.wasm"), join(PK, "perp_batch.zkey"));
  if (JSON.stringify(publicSignals) !== JSON.stringify(L.batchPublicSignals(b.input))) throw new Error("batch pubSignals order");
  const vkey = JSON.parse(readFileSync(join(PK, "perp_batch.vkey.json"), "utf8"));
  if (!(await snarkjs.groth16.verify(vkey, publicSignals, proof))) throw new Error("batch proof does not verify");
  const [a, bb, c] = JSON.parse(`[${await snarkjs.groth16.exportSolidityCallData(proof, publicSignals)}]`);
  const words = L.groth16Words(proof);
  if (JSON.stringify([...a, ...bb[0], ...bb[1], ...c].map(s)) !== JSON.stringify(words)) throw new Error("groth16Words differs");
  return {
    proof: words,
    market: b.input.market,
    kinds: b.input.kinds,
    inCommit: b.input.inCommit,
    outLeaf: b.input.outLeaf,
    tag: b.input.tag,
    leafIndex: b.input.leafIndex,
    totals: Object.fromEntries(L.BATCH_TOTALS.map((k) => [k, b.input[k]])),
    price: s(params.price),
    fundLong: s(params.fundLong),
    fundShort: s(params.fundShort),
    slots: b.slots,
  };
}

async function proveClose(args) {
  const input = L.closeInput(args);
  const { proof, publicSignals } = await snarkjs.groth16.fullProve(
    Object.fromEntries(Object.entries(input).filter(([k]) => !k.startsWith("_"))),
    join(PK, "perp_close.wasm"),
    join(PK, "perp_close.zkey"),
  );
  if (JSON.stringify(publicSignals) !== JSON.stringify(L.closePublicSignals(input))) throw new Error("close pubSignals order");
  const vkey = JSON.parse(readFileSync(join(PK, "perp_close.vkey.json"), "utf8"));
  if (!(await snarkjs.groth16.verify(vkey, publicSignals, proof))) throw new Error("close proof does not verify");
  return { proof: L.groth16Words(proof), root: input.root, tag: input.tag, closeCommit: input.closeCommit };
}

// ---------------------------------------------------------------------------------------------------- deposit
const dep = note("deposit", 1_000_000_000n);
append(dep.commitment);

// ---------------------------------------------------------------------------------------------------- opens
async function open(label, input, side, size, coll, extra = {}) {
  const change = note(`${label}/change`, input.amount - coll - RELAY_FEE);
  const posBlinding = L.det(`${label}/pos-blinding`);
  const order = { market: MARKET, side, size, coll, npk: S.npkOf(me.mpk, posBlinding), salt: L.det(`${label}/salt`), limit: 0n, tp: 0n, sl: 0n, ...extra };
  const orderNpk = L.orderNpkOf(order);
  const payload = Buffer.concat([
    L.encryptPayload(L.openPlaintext(order), op.VPK, L.detScalar(`${label}/payload-esk`)),
    L.encryptMemo(L.openMemoPlaintext({ posBlinding, ...order }), me.VPK, L.detScalar(`${label}/memo-esk`)),
  ]);
  const extHash = L.extHashOpen({ chainId: CHAIN_ID, perps: PERPS, market: MARKET, relayer: RELAYER, fee: RELAY_FEE, ct0: change.ciphertext, payload });
  const spend = await proveJoinSplit({
    inputs: [{ amount: input.amount, blinding: input.blinding, leafIndex: input.leafIndex }, { amount: 0n, blinding: L.det(`${label}/dummy`) }],
    outputs: [{ npk: change.npk, amount: change.amount }, { npk: orderNpk, amount: coll }],
    publicAmount: RELAY_FEE,
    extHash,
  });
  if (BigInt(spend.commitments[1]) !== L.orderCommitOf(order, USDG)) throw new Error("order commitment mismatch");
  change.leafIndex = append(change.commitment);
  return { label, change, order, posBlinding, payload, spend };
}

dep.leafIndex = 0;
const A = await open("A", dep, 1n, 500_000_000n, 100_000_000n);
const B = await open("B", A.change, 1n, 1_000_000_000n, 52_000_000n);
const C = await open("C", B.change, 0n, 300_000_000n, 60_000_000n);
const D = await open("D", C.change, 1n, 200_000_000n, 50_000_000n, { limit: P1, sl: 189_00000000n });

// ---------------------------------------------------------------------------------------------------- settle 1
const base = { market: MARKET, usdg: BigInt(USDG), ...PARAMS };
const p1 = { ...base, price: P1, fundLong: L.FUND_OFFSET, fundShort: L.FUND_OFFSET };
const settle1 = await proveBatch(p1, [
  { kind: L.KIND.open, order: A.order },
  { kind: L.KIND.open, order: B.order },
  { kind: L.KIND.refund, order: C.order },
  { kind: L.KIND.open, order: D.order },
]);
const posA = { ...settle1.slots[0].position, blinding: A.posBlinding };
const posB = settle1.slots[1].position;
posA.leafIndex = append(settle1.outLeaf[0]);
posB.leafIndex = append(settle1.outLeaf[1]);
const refundC = append(settle1.outLeaf[2]);
const posD = settle1.slots[3].position;
posD.leafIndex = append(settle1.outLeaf[3]);
const feesIn1 = BigInt(settle1.totals.feesIn);

// ---------------------------------------------------------------------------------------------------- close A
const closeOut = L.det("A/close-out-blinding");
const npkOut = S.npkOf(me.mpk, closeOut);
const closeSalt = L.det("A/close-salt");
const closePayload = Buffer.concat([
  L.encryptPayload(L.closePlaintext({ ...posA, npkOut, closeSalt }), op.VPK, L.detScalar("A/close-payload-esk")),
  L.encryptMemo(L.closeMemoPlaintext({ closeBlinding: closeOut, closeSalt, leafIndex: BigInt(posA.leafIndex) }), me.VPK, L.detScalar("A/close-memo-esk")),
]);
const closeExt = L.extHashClose({ chainId: CHAIN_ID, perps: PERPS, market: MARKET, relayer: RELAYER, payload: closePayload });
const closeA = await proveClose({ keys: me, pos: posA, t: treeNow(), npkOut, closeSalt, extHash: closeExt });

// ---------------------------------------------------------------------------------------------------- settle 2
// Funding since settle 1 (T0+31 -> T0+91), as CalyxPrivatePerps._accrueFunding computes it.
const vault = LP + feesIn1;
const skew = posA.size + posB.size + posD.size;
const rate = (skew * FUNDING_K) / vault;
const delta = rate * 60n;
const p2 = { ...base, price: P2, fundLong: L.FUND_OFFSET + delta, fundShort: L.FUND_OFFSET - delta };
const settle2 = await proveBatch(p2, [
  { kind: L.KIND.close, pos: posA, npkOut, closeSalt },
  { kind: L.KIND.liquidate, pos: posB, leafIndex: posB.leafIndex },
  { kind: L.KIND.trigger, pos: posD, leafIndex: posD.leafIndex },
]);
const payoutA = append(settle2.outLeaf[0]);
const payoutD = append(settle2.outLeaf[2]);

// ---------------------------------------------------------------------------------------------------- withdraw
const wFee = 1_000_000n;
const wAmount = 500_000_000n;
const wChange = note("withdraw/change", D.change.amount - wAmount);
const wDummy = note("withdraw/dummy", 0n);
const wExt = L.extHashWithdraw({ chainId: CHAIN_ID, perps: PERPS, recipient: RECIPIENT, relayer: RELAYER, fee: wFee, ct0: wChange.ciphertext, ct1: wDummy.ciphertext });
const withdraw = await proveJoinSplit({
  inputs: [{ amount: D.change.amount, blinding: D.change.blinding, leafIndex: D.change.leafIndex }, { amount: 0n, blinding: L.det("withdraw/dummy-in") }],
  outputs: [{ npk: wChange.npk, amount: wChange.amount }, { npk: wDummy.npk, amount: 0n }],
  publicAmount: wAmount,
  extHash: wExt,
});
append(wChange.commitment);
append(wDummy.commitment);

// ---------------------------------------------------------------------------------------------------- write
const openJson = (o) => ({
  spend: o.spend,
  ct0: hex(o.change.ciphertext),
  payload: hex(o.payload),
  changeCommitment: s(o.change.commitment),
  orderCommitment: s(o.spend.commitments[1]),
});
const batchJson = (b) => ({
  proof: b.proof, market: b.market, kinds: b.kinds, inCommit: b.inCommit, outLeaf: b.outLeaf, tag: b.tag, leafIndex: b.leafIndex,
  totals: b.totals, price: b.price, fundLong: b.fundLong, fundShort: b.fundShort,
});
const out = {
  spec: L.SPEC_VERSION,
  env: { chainId: CHAIN_ID, perps: PERPS, usdg: USDG, relayer: RELAYER, recipient: RECIPIENT, t0: T0, lp: s(LP), p1: s(P1), p2: s(P2),
    operatorKey: hex(S.packPoint(op.VPK)), relayFee: s(RELAY_FEE), params: Object.fromEntries(Object.entries(PARAMS).map(([k, v]) => [k, s(v)])) },
  deposit: { npk: s(dep.npk), amount: s(dep.amount), ciphertext: hex(dep.ciphertext), commitment: s(dep.commitment) },
  openA: openJson(A),
  openB: openJson(B),
  openC: openJson(C),
  openD: openJson(D),
  settle1: batchJson(settle1),
  closeA: { ...closeA, payload: hex(closePayload) },
  settle2: { ...batchJson(settle2), payoutA: s(settle2.slots[0].payout), valueA: s(settle2.slots[0].value.value), payoutD: s(settle2.slots[2].payout) },
  withdraw: { spend: withdraw, ct0: hex(wChange.ciphertext), ct1: hex(wDummy.ciphertext), fee: s(wFee), amount: s(wAmount) },
  roots: { final: s(treeNow().root) },
  leafCount: leaves.length,
  indices: { posA: posA.leafIndex, posB: posB.leafIndex, refundC, posD: posD.leafIndex, payoutA, payoutD },
};
mkdirSync(join(contracts, "test", "fixtures"), { recursive: true });
writeFileSync(join(contracts, "test", "fixtures", "private-perps.json"), JSON.stringify(out, null, 2) + "\n");
console.log("wrote test/fixtures/private-perps.json", { leaves: leaves.length, payoutA: s(settle2.slots[0].payout), delta: s(delta) });
await globalThis.curve_bn128?.terminate?.();
process.exit(0);

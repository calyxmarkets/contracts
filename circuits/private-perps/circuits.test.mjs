// Circuit tests for Private Perps: witness generation with the compiled circuits (build.mjs), which enforces every
// constraint, against the reference math in lib.mjs. Run from the contracts folder:
//   node --test circuits/private-perps/circuits.test.mjs
// Each rejection test breaks exactly one rule and expects witness generation to fail.
import { test } from "node:test";
import assert from "node:assert/strict";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { readFileSync } from "node:fs";
import * as snarkjs from "snarkjs";
import { keccak256, toBytes } from "viem";
import * as L from "./lib.mjs";

const S = L.S;
const here = dirname(fileURLToPath(import.meta.url));
const B = join(here, "build");
const BATCH_WASM = join(B, "perp_batch_js", "perp_batch.wasm");
const CLOSE_WASM = join(B, "perp_close_js", "perp_close.wasm");

async function witness(wasm, input) {
  const clean = Object.fromEntries(Object.entries(input).filter(([k]) => !k.startsWith("_")));
  const w = { type: "mem" };
  await snarkjs.wtns.calculate(clean, wasm, w);
  return w;
}
const accepts = (wasm, input) => witness(wasm, input);
const rejects = (wasm, input) => assert.rejects(() => witness(wasm, input));

const USDG = BigInt("0x0000000000000000000000000000000000005d06");
const PRICE = 200_00000000n; // 200.00, 8 decimals
const params = (over = {}) => ({
  market: 1n,
  usdg: USDG,
  price: PRICE,
  fundLong: L.encodeFund(0n),
  fundShort: L.encodeFund(0n),
  maxLeverage: 20n,
  openFeeBps: 6n,
  closeFeeBps: 6n,
  maintBps: 100n,
  execFee: 100_000n, // 0.10 USDG
  ...over,
});
const keys = S.deriveKeys(Buffer.from(keccak256(toBytes("calyx-private-perps/test/seed")).slice(2), "hex"));
const order = (label, over = {}) => ({
  side: 1n,
  size: 1_000_000_000n, // 1,000 USDG notional
  coll: 100_000_000n, // 100 USDG
  npk: S.npkOf(keys.mpk, L.det(`${label}/blinding`)),
  salt: L.det(`${label}/salt`),
  ...over,
});
const position = (label, over = {}) => ({
  side: 1n,
  size: 1_000_000_000n,
  entry: PRICE,
  coll: 99_400_000n,
  fund: L.encodeFund(0n),
  salt: L.det(`${label}/salt`),
  npk: S.npkOf(keys.mpk, L.det(`${label}/blinding`)),
  ...over,
});

test("domain constants match the circuit (common.circom)", () => {
  const src = readFileSync(join(here, "common.circom"), "utf8");
  for (const [name, v] of Object.entries({ PERP_TAG: L.PERP_TAG, ORDER_DOMAIN: L.ORDER_DOMAIN, CLOSE_DOMAIN: L.CLOSE_DOMAIN, TAG_DOMAIN: L.TAG_DOMAIN })) {
    assert.match(src, new RegExp(`function ${name}\\(\\) \\{ return ${v}; \\}`), name);
    assert.ok(v > 1n << 160n, `${name} can never equal an asset id`);
  }
});

test("batch: every kind in one proof, totals match the reference", async () => {
  const p = params({ fundLong: L.encodeFund(5n * 10n ** 14n), fundShort: L.encodeFund(-5n * 10n ** 14n) });
  const { input, slots, totals } = L.batchInput(p, [
    { kind: L.KIND.open, order: order("o1") },
    { kind: L.KIND.open, order: order("o2", { side: 0n, size: 500_000_000n, coll: 50_000_000n }) },
    { kind: L.KIND.refund, order: order("r1") },
    { kind: L.KIND.close, pos: position("c1", { entry: 180_00000000n }), npkOut: L.det("c1/out"), closeSalt: L.det("c1/cs") },
    { kind: L.KIND.close, pos: position("c2", { side: 0n, entry: 220_00000000n }), npkOut: L.det("c2/out"), closeSalt: L.det("c2/cs"), tp: 205_00000000n },
    { kind: L.KIND.liquidate, pos: position("l1", { entry: 300_00000000n, coll: 10_000_000n }), leafIndex: 7n },
  ]);
  await accepts(BATCH_WASM, input);
  assert.equal(totals.collateralIn, 150_000_000n);
  assert.equal(totals.feesIn, 600_000n + 300_000n);
  assert.equal(totals.refundOut, 100_000_000n);
  assert.equal(totals.openLong, 1_000_000_000n);
  assert.equal(totals.openShort, 500_000_000n);
  assert.equal(slots[3].payout > 0n, true);
  assert.equal(L.batchPublicSignals(input).length, 57);
});

test("batch: an empty batch (all NONE) is valid", async () => {
  const { input } = L.batchInput(params(), []);
  await accepts(BATCH_WASM, input);
});

test("close value: profit cap, losses floor at zero, execution fee capped", () => {
  const p = params();
  const ctx = { price: PRICE * 3n, fundNow: L.encodeFund(0n), closeFeeBps: 6n, execFee: 100_000n, maintBps: 100n };
  const winner = L.valueOf(position("cap"), ctx);
  assert.equal(winner.pre, 99_400_000n + 1_000_000_000n, "profit capped at collateral + size");
  const loser = L.valueOf(position("loss"), { ...ctx, price: PRICE / 2n });
  assert.equal(loser.payout, 0n);
  assert.equal(loser.execX, 0n);
  assert.ok(loser.liquidatable);
  void p;
});

test("batch: funding is charged to the paying side and paid to the other", async () => {
  const p = params({ fundLong: L.encodeFund(10n ** 16n), fundShort: L.encodeFund(-(10n ** 16n)) }); // 1% of size
  const { input, slots } = L.batchInput(p, [
    { kind: L.KIND.close, pos: position("fl"), npkOut: L.det("fl/out"), closeSalt: L.det("fl/cs") },
    { kind: L.KIND.close, pos: position("fs", { side: 0n }), npkOut: L.det("fs/out"), closeSalt: L.det("fs/cs") },
  ]);
  await accepts(BATCH_WASM, input);
  assert.equal(slots[0].value.owed, 10_000_000n);
  assert.equal(slots[1].value.owed, -10_000_000n);
  assert.ok(slots[1].payout > slots[0].payout);
});

// ---- rejections ----

const base = () => L.batchInput(params(), [{ kind: L.KIND.open, order: order("x") }]).input;

test("rejects: a tampered output leaf", async () => {
  const input = base();
  input.outLeaf[0] = (BigInt(input.outLeaf[0]) + 1n).toString();
  await rejects(BATCH_WASM, input);
});

test("rejects: a tampered total", async () => {
  const input = base();
  input.openLong = (BigInt(input.openLong) - 1n).toString();
  await rejects(BATCH_WASM, input);
});

test("rejects: kinds that do not match the slots", async () => {
  const input = base();
  input.kinds = "4";
  await rejects(BATCH_WASM, input);
});

test("rejects: two kind flags in one slot", async () => {
  const input = base();
  input.isRefund[0] = "1";
  await rejects(BATCH_WASM, input);
});

test("rejects: an open above the maximum leverage", async () => {
  const input = base();
  // 100 USDG collateral, 20x max: 2,000 USDG is the most; ask 5,000 by editing the witness and its commitments.
  const o = order("lev", { size: 5_000_000_000n });
  const good = L.batchInput(params({ maxLeverage: 100n }), [{ kind: L.KIND.open, order: o }]).input;
  good.maxLeverage = "20";
  await rejects(BATCH_WASM, good);
  void input;
});

test("rejects: an open whose collateral does not cover the fee", async () => {
  const o = order("fee", { coll: 100n, size: 1_000_000_000n });
  const p = params({ maxLeverage: 100n });
  const fake = L.batchInput(p, [{ kind: L.KIND.refund, order: o }]).input;
  fake.isRefund[0] = "0";
  fake.isOpen[0] = "1";
  fake.kinds = "1";
  await rejects(BATCH_WASM, fake);
});

test("rejects: liquidating a healthy position", async () => {
  const healthy = position("h");
  const p = params();
  const v = L.valueOf(healthy, { price: p.price, fundNow: p.fundLong, closeFeeBps: 6n, execFee: 100_000n, maintBps: 100n });
  assert.equal(v.liquidatable, false);
  const sick = position("h", { entry: 400_00000000n });
  const good = L.batchInput(p, [{ kind: L.KIND.liquidate, pos: sick, leafIndex: 3n }]).input;
  good.entry[0] = healthy.entry.toString();
  good.inCommit[0] = L.positionLeafOf({ market: 1n, ...healthy }).toString();
  await rejects(BATCH_WASM, good);
});

test("rejects: a take-profit close before the price reaches it", async () => {
  const pos = position("tp", { entry: 180_00000000n });
  const p = params();
  const ok = L.batchInput(p, [{ kind: L.KIND.close, pos, npkOut: L.det("tp/out"), closeSalt: L.det("tp/cs"), tp: 199_00000000n }]).input;
  await accepts(BATCH_WASM, ok);
  const not = { ...ok, tp: ["250" + "00000000", ...ok.tp.slice(1)] };
  not.inCommit = [...ok.inCommit];
  not.inCommit[0] = L.closeCommitOf({ posHash: L.posHashOf({ market: 1n, ...pos }), npkOut: L.det("tp/out"), closeSalt: L.det("tp/cs"), tp: 250_00000000n }).toString();
  await rejects(BATCH_WASM, not);
});

test("rejects: a stop-loss close before the price reaches it (short)", async () => {
  const pos = position("sl", { side: 0n, entry: 190_00000000n });
  const p = params();
  const ok = L.batchInput(p, [{ kind: L.KIND.close, pos, npkOut: L.det("sl/out"), closeSalt: L.det("sl/cs"), sl: 199_00000000n }]).input;
  await accepts(BATCH_WASM, ok);
  const not = { ...ok, sl: ["210" + "00000000", ...ok.sl.slice(1)], inCommit: [...ok.inCommit] };
  not.inCommit[0] = L.closeCommitOf({ posHash: L.posHashOf({ market: 1n, ...pos }), npkOut: L.det("sl/out"), closeSalt: L.det("sl/cs"), sl: 210_00000000n }).toString();
  await rejects(BATCH_WASM, not);
});

test("rejects: a leaf index on a slot that is not a liquidation", async () => {
  const input = base();
  input.leafIndex[0] = "5";
  await rejects(BATCH_WASM, input);
});

test("rejects: an order of another market", async () => {
  const input = base();
  input.market = "2";
  await rejects(BATCH_WASM, input);
});

test("rejects: a close paying more than the position is worth", async () => {
  const pos = position("pay", { entry: 180_00000000n });
  const ok = L.batchInput(params(), [{ kind: L.KIND.close, pos, npkOut: L.det("pay/out"), closeSalt: L.det("pay/cs") }]);
  const input = ok.input;
  input.payoutOut = (ok.totals.payoutOut + 1n).toString();
  await rejects(BATCH_WASM, input);
  const input2 = L.batchInput(params(), [{ kind: L.KIND.close, pos, npkOut: L.det("pay/out"), closeSalt: L.det("pay/cs") }]).input;
  input2.outLeaf[0] = L.cashLeafOf(L.det("pay/out"), USDG, ok.slots[0].payout + 1n).toString();
  await rejects(BATCH_WASM, input2);
});

// ---- close request circuit ----

function closeFixture() {
  const blinding = L.det("own/blinding");
  const pos = { market: 1n, side: 1n, size: 1_000_000_000n, entry: PRICE, coll: 99_400_000n, fund: L.encodeFund(0n), salt: L.det("own/salt"), blinding };
  const npk = S.npkOf(keys.mpk, blinding);
  const leaf = L.positionLeafOf({ ...pos, npk });
  const leaves = [L.det("other0"), L.det("other1"), leaf, L.det("other3")];
  pos.leafIndex = 2;
  return { pos, t: S.tree(leaves) };
}

test("close: the owner's request is accepted and binds tag and close commitment", async () => {
  const { pos, t } = closeFixture();
  const input = L.closeInput({ keys, pos, t, npkOut: L.det("own/out"), closeSalt: L.det("own/cs"), tp: 0n, sl: 0n, extHash: 123n });
  await accepts(CLOSE_WASM, input);
  assert.equal(BigInt(input.tag), L.tagOf(pos.salt, 2));
});

test("close: rejects someone else's keys", async () => {
  const { pos, t } = closeFixture();
  const other = S.deriveKeys(Buffer.from(keccak256(toBytes("calyx-private-perps/test/other")).slice(2), "hex"));
  const input = L.closeInput({ keys: other, pos, t, npkOut: L.det("own/out"), closeSalt: L.det("own/cs"), extHash: 1n });
  await rejects(CLOSE_WASM, input);
});

test("close: rejects a tag for another leaf index", async () => {
  const { pos, t } = closeFixture();
  const input = L.closeInput({ keys, pos, t, npkOut: L.det("own/out"), closeSalt: L.det("own/cs"), extHash: 1n });
  input.tag = L.tagOf(pos.salt, 3).toString();
  await rejects(CLOSE_WASM, input);
});

test("close: rejects a request for another market or with changed position data", async () => {
  const { pos, t } = closeFixture();
  const input = L.closeInput({ keys, pos, t, npkOut: L.det("own/out"), closeSalt: L.det("own/cs"), extHash: 1n });
  await rejects(CLOSE_WASM, { ...input, market: "2" });
  await rejects(CLOSE_WASM, { ...input, size: "2000000000" });
});

test("close: rejects a close commitment for another payout key", async () => {
  const { pos, t } = closeFixture();
  const input = L.closeInput({ keys, pos, t, npkOut: L.det("own/out"), closeSalt: L.det("own/cs"), extHash: 1n });
  await rejects(CLOSE_WASM, { ...input, npkOut: L.det("thief").toString() });
});

// ---- payloads ----

test("payloads: open and close round-trip to the operator key only", () => {
  const op = S.deriveKeys(Buffer.from(keccak256(toBytes("calyx-private-perps/test/operator")).slice(2), "hex"));
  const o = { market: 3n, ...order("pl") };
  const ct = L.encryptPayload(L.openPlaintext(o), op.VPK, L.detScalar("pl/esk"));
  assert.equal(ct.length, L.OPERATOR_OPEN_BYTES);
  const back = L.decryptPayload(ct, op.vsk);
  assert.equal(back.kind, "open");
  for (const k of ["market", "side", "size", "coll", "npk", "salt"]) assert.equal(back[k], o[k], k);
  assert.equal(L.decryptPayload(ct, keys.vsk), null);

  const c = { market: 3n, ...position("pc"), npkOut: L.det("pc/out"), closeSalt: L.det("pc/cs"), tp: 1n, sl: 2n };
  const ct2 = L.encryptPayload(L.closePlaintext(c), op.VPK, L.detScalar("pc/esk"));
  assert.equal(ct2.length, L.OPERATOR_CLOSE_BYTES);
  const back2 = L.decryptPayload(ct2, op.vsk);
  for (const k of ["market", "side", "size", "entry", "coll", "fund", "salt", "npkOut", "closeSalt", "tp", "sl"]) assert.equal(back2[k], c[k], k);
});

test("payloads: the owner memo travels with the order and only the owner reads it", () => {
  const op = S.deriveKeys(Buffer.from(keccak256(toBytes("calyx-private-perps/test/operator")).slice(2), "hex"));
  const o = { market: 3n, ...order("memo") };
  const full = Buffer.concat([
    L.encryptPayload(L.openPlaintext(o), op.VPK, L.detScalar("memo/esk")),
    L.encryptMemo(L.openMemoPlaintext({ posBlinding: L.det("memo/blinding"), ...o }), keys.VPK, L.detScalar("memo/esk2")),
  ]);
  assert.equal(full.length, L.OPEN_PAYLOAD_BYTES);
  assert.equal(L.decryptPayload(full, op.vsk).npk, o.npk, "operator reads its part of the full payload");
  const m = L.decryptMemo(full, keys.vsk);
  assert.equal(m.posBlinding, L.det("memo/blinding"));
  assert.equal(S.npkOf(keys.mpk, m.posBlinding), o.npk, "the owner recovers the position key from the memo");
  assert.equal(L.decryptMemo(full, op.vsk), null);
  const cm = L.closeMemoPlaintext({ closeBlinding: 5n, closeSalt: 6n, leafIndex: 4294967295n, tp: 7n, sl: 8n });
  assert.deepEqual(L.parseMemo(cm), { kind: "close", closeBlinding: 5n, closeSalt: 6n, leafIndex: 4294967295n, tp: 7n, sl: 8n });
});

// ---- v2: limit orders and the position's own take-profit / stop-loss ----

test("limit: a long limit opens at or below its price and not above", async () => {
  const p = params();
  const ok = L.batchInput(p, [{ kind: L.KIND.open, order: order("lim", { limit: PRICE }) }]);
  await accepts(BATCH_WASM, ok.input);
  assert.equal(ok.slots[0].position.entry, PRICE);
  assert.throws(() => L.batchInput(p, [{ kind: L.KIND.open, order: order("lim2", { limit: PRICE - 1n }) }]), /limit/);
  // forge the witness past the JS check: the circuit refuses it
  const o = order("lim3", { limit: PRICE - 1n });
  const forged = L.batchInput(params({ price: PRICE - 1n }), [{ kind: L.KIND.open, order: o }]).input;
  forged.price = PRICE.toString();
  await rejects(BATCH_WASM, forged);
});

test("limit: a short limit opens at or above its price; a limit order can always be refunded", async () => {
  const o = order("slim", { side: 0n, limit: PRICE + 5n });
  assert.throws(() => L.batchInput(params(), [{ kind: L.KIND.open, order: o }]), /limit/);
  await accepts(BATCH_WASM, L.batchInput(params({ price: PRICE + 5n }), [{ kind: L.KIND.open, order: o }]).input);
  await accepts(BATCH_WASM, L.batchInput(params(), [{ kind: L.KIND.refund, order: o }]).input);
});

test("trigger: a position's own take-profit fires and pays its owner key", async () => {
  const pos = position("trg", { entry: 180_00000000n, tp: 199_00000000n });
  const b = L.batchInput(params(), [{ kind: L.KIND.trigger, pos, leafIndex: 9n }]);
  await accepts(BATCH_WASM, b.input);
  assert.equal(BigInt(b.input.outLeaf[0]), L.cashLeafOf(pos.npk, USDG, b.slots[0].payout));
  assert.equal(BigInt(b.input.tag[0]), L.tagOf(pos.salt, 9n));
  assert.ok(b.slots[0].payout > pos.coll, "a winning exit");
});

test("trigger: refused when the level is not reached or none is set", async () => {
  const pos = position("trg2", { entry: 180_00000000n, tp: 210_00000000n });
  assert.throws(() => L.batchInput(params(), [{ kind: L.KIND.trigger, pos, leafIndex: 3n }]), /not reached/);
  const ok = L.batchInput(params({ price: 210_00000000n }), [{ kind: L.KIND.trigger, pos, leafIndex: 3n }]).input;
  await rejects(BATCH_WASM, { ...ok, price: PRICE.toString() });
  const none = position("trg3", { entry: 180_00000000n });
  const forced = L.batchInput(params(), [{ kind: L.KIND.close, pos: none, npkOut: 1n, closeSalt: 2n }]).input;
  forced.isClose[0] = "0";
  forced.isTrig[0] = "1";
  forced.kinds = "5";
  await rejects(BATCH_WASM, forced);
});

test("trigger: a short's stop-loss fires above it", async () => {
  const pos = position("trg4", { side: 0n, entry: 190_00000000n, sl: 199_00000000n });
  await accepts(BATCH_WASM, L.batchInput(params(), [{ kind: L.KIND.trigger, pos, leafIndex: 1n }]).input);
});

test("open keeps the order's take-profit / stop-loss in the position", async () => {
  const o = order("keep", { tp: 250_00000000n, sl: 150_00000000n });
  const b = L.batchInput(params(), [{ kind: L.KIND.open, order: o }]);
  await accepts(BATCH_WASM, b.input);
  assert.equal(b.slots[0].position.tp, 250_00000000n);
  assert.equal(BigInt(b.input.outLeaf[0]), L.positionLeafOf(b.slots[0].position));
});

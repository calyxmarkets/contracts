// Private Perps reference helpers for Node (circuit tests, fixtures, the operator service). Implements
// circuits/private-perps/README.md (SPEC 1.0.0) on top of the Shield helpers (keys, notes, Poseidon, tree, BabyJubJub):
// order/position/close hashes, the value math the batch circuit enforces, the circuits' witness inputs, operator
// payload encryption and extHash. The app's browser implementation checks the same fixture.
import { createCipheriv, createDecipheriv, hkdfSync } from "node:crypto";
import { encodeAbiParameters, keccak256, toBytes, getAddress } from "viem";
import * as S from "../shield-pool/lib.mjs";

export { S };
export const SPEC_VERSION = "1.0.0";
export const F = S.F;
export const LEVELS = S.LEVELS;
export const SLOTS = 8;
export const WAD = 10n ** 18n;
export const BPS = 10_000n;
/** Funding indices are signed on chain; the circuits see index + FUND_OFFSET. */
export const FUND_OFFSET = 1n << 126n;
export const KIND = { none: 0, open: 1, close: 2, liquidate: 3, refund: 4, trigger: 5 };

const domain = (name) => BigInt(keccak256(toBytes(`calyx-private-perps/${name}`))) % F;
export const PERP_TAG = domain("position");
export const ORDER_DOMAIN = domain("order");
export const CLOSE_DOMAIN = domain("close");
export const TAG_DOMAIN = domain("tag");

const P = S.poseidon;
const big = (x) => BigInt(x);

// ---------------------------------------------------------------------------------------------------- hashes

/** limit (0 = market order), tp / sl (the position's own take-profit / stop-loss, 0 = unset): 8-decimal prices. */
export const orderNpkOf = ({ market, side, size, npk, salt, limit = 0n, tp = 0n, sl = 0n }) =>
  P([ORDER_DOMAIN, big(market), big(side), big(size), big(npk), big(salt), big(limit), big(tp), big(sl)]);
/** The order note the Shield JoinSplit circuit creates as its second output. */
export const orderCommitOf = (order, usdg) => S.commitmentOf(orderNpkOf(order), big(usdg), big(order.coll));
export const posHashOf = ({ market, side, size, entry, coll, fund, salt, tp = 0n, sl = 0n }) =>
  P([big(market), big(side), big(size), big(entry), big(coll), big(fund), big(salt), big(tp), big(sl)]);
export const positionLeafOf = (pos) => P([big(pos.npk), PERP_TAG, posHashOf(pos)]);
export const closeCommitOf = ({ posHash, npkOut, closeSalt, tp = 0n, sl = 0n }) =>
  P([CLOSE_DOMAIN, big(posHash), big(npkOut), big(closeSalt), big(tp), big(sl)]);
export const tagOf = (salt, leafIndex) => P([TAG_DOMAIN, big(salt), big(leafIndex)]);
export const cashLeafOf = (npk, usdg, amount) => S.commitmentOf(big(npk), big(usdg), big(amount));
export const encodeFund = (signed) => FUND_OFFSET + big(signed);

// ---------------------------------------------------------------------------------------------------- math

const absDiv = (num, den) => num / den; // num, den >= 0
const sgn = (x) => (x < 0n ? -1n : 1n);
const abs = (x) => (x < 0n ? -x : x);

export const openFeeOf = (size, openFeeBps) => (big(size) * big(openFeeBps)) / BPS;
export const unitsOf = (size, price) => (big(size) * WAD) / big(price);

/**
 * The batch circuit's value math for a position at `price`, with the side's current funding index `fundNow`
 * (offset-encoded). Returns every intermediate so tests can compare with the contract and the circuit.
 */
export function valueOf(pos, { price, fundNow, closeFeeBps, execFee, maintBps }) {
  const size = big(pos.size);
  const entry = big(pos.entry);
  const C = big(pos.coll);
  const dir = (big(pos.side) === 1n ? 1n : -1n) * (big(price) - entry);
  const gain = sgn(dir) * absDiv(size * abs(dir), entry);
  const fd = big(fundNow) - big(pos.fund);
  const owed = sgn(fd) * absDiv(size * abs(fd), WAD);
  const closeFee = (size * big(closeFeeBps)) / BPS;
  const value = C + gain - owed - closeFee;
  const posV = value > 0n ? value : 0n;
  const cap = C + size;
  const pre = posV < cap ? posV : cap;
  const execX = pre < big(execFee) ? pre : big(execFee);
  const payout = pre - execX;
  const maint = (size * big(maintBps)) / BPS;
  return { gain, owed, closeFee, value, pre, execX, payout, maint, liquidatable: value < maint };
}

/** Whether a close request with take-profit `tp` / stop-loss `sl` (0 = unset) may settle at `price`. */
/** Whether an order with limit price `limit` (0 = market) may open at `price`. */
export function limitOk({ side, limit = 0n }, price) {
  limit = big(limit);
  if (limit === 0n) return true;
  return big(side) === 1n ? big(price) <= limit : big(price) >= limit;
}

/** Whether a position's own take-profit / stop-loss fires at `price` (at least one must be set). */
export const ownTriggerFires = ({ side, tp = 0n, sl = 0n }, price) => (big(tp) !== 0n || big(sl) !== 0n) && triggerOk({ side, tp, sl }, price);

export function triggerOk({ side, tp = 0n, sl = 0n }, price) {
  tp = big(tp);
  sl = big(sl);
  price = big(price);
  if (tp === 0n && sl === 0n) return true;
  const long = big(side) === 1n;
  const tpHit = tp !== 0n && (long ? price >= tp : price <= tp);
  const slHit = sl !== 0n && (long ? price <= sl : price >= sl);
  return tpHit || slHit;
}

// ---------------------------------------------------------------------------------------------------- batch witness

const ZERO_SLOT = { kind: 0 };

/**
 * PerpBatch(8) input. `params` = { market, usdg, price, fundLong, fundShort (offset-encoded), maxLeverage, openFeeBps,
 * closeFeeBps, maintBps, execFee }. `slots[i]` is one of
 *   { kind: 1 (open) | 4 (refund), order: { side, size, coll, npk, salt } }
 *   { kind: 2 (close), pos: { side, size, entry, coll, fund, salt }, npkOut, closeSalt, tp, sl }
 *   { kind: 3 (liquidate) | 5 (trigger), pos: { side, size, entry, coll, fund, salt, tp, sl, npk }, leafIndex }
 * Orders may carry limit, tp, sl; positions carry their own tp, sl (0 = unset).
 * Returns { input, slots: per-slot results (inCommit, outLeaf, tag, payout, position for opens), totals }.
 */
export function batchInput(params, slotsIn) {
  if (slotsIn.length > SLOTS) throw new Error("too many slots");
  const p = Object.fromEntries(Object.entries(params).map(([k, v]) => [k, big(v)]));
  const slots = [...slotsIn, ...Array(SLOTS - slotsIn.length).fill(ZERO_SLOT)];
  const T = {
    openLong: 0n, openShort: 0n, closeLong: 0n, closeShort: 0n,
    unitsOpenLong: 0n, unitsOpenShort: 0n, unitsCloseLong: 0n, unitsCloseShort: 0n,
    collateralIn: 0n, feesIn: 0n, collateralOut: 0n, payoutOut: 0n, execOut: 0n, refundOut: 0n,
  };
  const priv = {
    isOpen: [], isClose: [], isLiq: [], isRefund: [], isTrig: [], side: [], size: [], coll: [], entry: [], fund: [],
    npk: [], salt: [], npkOut: [], closeSalt: [], tp: [], sl: [], limit: [], ptp: [], psl: [],
  };
  const pub = { inCommit: [], outLeaf: [], tag: [], leafIndex: [] };
  const results = [];
  let kinds = 0n;
  const curIdx = (side) => (big(side) === 1n ? p.fundLong : p.fundShort);

  slots.forEach((s, i) => {
    const kind = s.kind ?? 0;
    kinds += BigInt(kind) * 8n ** BigInt(i);
    const row = { isOpen: 0n, isClose: 0n, isLiq: 0n, isRefund: 0n, isTrig: 0n, side: 0n, size: 0n, coll: 0n, entry: 0n, fund: 0n,
      npk: 0n, salt: 0n, npkOut: 0n, closeSalt: 0n, tp: 0n, sl: 0n, limit: 0n, ptp: 0n, psl: 0n };
    const out = { kind, inCommit: 0n, outLeaf: 0n, tag: 0n, leafIndex: 0n };

    if (kind === KIND.open || kind === KIND.refund) {
      const o = s.order;
      Object.assign(row, { side: big(o.side), size: big(o.size), coll: big(o.coll), npk: big(o.npk), salt: big(o.salt),
        limit: big(o.limit ?? 0n), ptp: big(o.tp ?? 0n), psl: big(o.sl ?? 0n) });
      out.inCommit = orderCommitOf({ market: p.market, ...o }, p.usdg);
      if (kind === KIND.open) {
        row.isOpen = 1n;
        const fee = openFeeOf(o.size, p.openFeeBps);
        if (big(o.coll) < fee) throw new Error(`slot ${i}: collateral below the open fee`);
        if (!limitOk(o, p.price)) throw new Error(`slot ${i}: limit price not reached`);
        const pos = { market: p.market, side: big(o.side), size: big(o.size), entry: p.price, coll: big(o.coll) - fee,
          fund: curIdx(o.side), salt: big(o.salt), tp: row.ptp, sl: row.psl, npk: big(o.npk) };
        if (pos.size === 0n || pos.size > pos.coll * p.maxLeverage) throw new Error(`slot ${i}: leverage`);
        out.outLeaf = positionLeafOf(pos);
        out.position = pos;
        const u = unitsOf(o.size, p.price);
        if (big(o.side) === 1n) { T.openLong += pos.size; T.unitsOpenLong += u; } else { T.openShort += pos.size; T.unitsOpenShort += u; }
        T.collateralIn += big(o.coll);
        T.feesIn += fee;
      } else {
        row.isRefund = 1n;
        out.outLeaf = cashLeafOf(o.npk, p.usdg, o.coll);
        out.payout = big(o.coll);
        T.refundOut += big(o.coll);
      }
    } else if (kind === KIND.close || kind === KIND.liquidate || kind === KIND.trigger) {
      const pos = { market: p.market, tp: 0n, sl: 0n, ...s.pos };
      Object.assign(row, { side: big(pos.side), size: big(pos.size), coll: big(pos.coll), entry: big(pos.entry),
        fund: big(pos.fund), salt: big(pos.salt), ptp: big(pos.tp), psl: big(pos.sl) });
      const v = valueOf(pos, { price: p.price, fundNow: curIdx(pos.side), closeFeeBps: p.closeFeeBps, execFee: p.execFee, maintBps: p.maintBps });
      const ph = posHashOf(pos);
      const u = unitsOf(pos.size, pos.entry);
      if (big(pos.side) === 1n) { T.closeLong += big(pos.size); T.unitsCloseLong += u; } else { T.closeShort += big(pos.size); T.unitsCloseShort += u; }
      T.collateralOut += big(pos.coll);
      if (kind === KIND.close) {
        row.isClose = 1n;
        Object.assign(row, { npkOut: big(s.npkOut), closeSalt: big(s.closeSalt), tp: big(s.tp ?? 0n), sl: big(s.sl ?? 0n) });
        if (!triggerOk({ side: pos.side, tp: row.tp, sl: row.sl }, p.price)) throw new Error(`slot ${i}: trigger not hit`);
        out.inCommit = closeCommitOf({ posHash: ph, npkOut: s.npkOut, closeSalt: s.closeSalt, tp: row.tp, sl: row.sl });
        out.outLeaf = cashLeafOf(s.npkOut, p.usdg, v.payout);
        out.payout = v.payout;
        T.payoutOut += v.payout;
        T.execOut += v.execX;
      } else if (kind === KIND.liquidate) {
        row.isLiq = 1n;
        row.npk = big(pos.npk);
        if (!v.liquidatable) throw new Error(`slot ${i}: position is healthy`);
        out.leafIndex = big(s.leafIndex);
        out.inCommit = positionLeafOf(pos);
        out.tag = tagOf(pos.salt, s.leafIndex);
        T.execOut += p.execFee;
      } else {
        row.isTrig = 1n;
        row.npk = big(pos.npk);
        if (!ownTriggerFires(pos, p.price)) throw new Error(`slot ${i}: take-profit / stop-loss not reached`);
        out.leafIndex = big(s.leafIndex);
        out.inCommit = positionLeafOf(pos);
        out.tag = tagOf(pos.salt, s.leafIndex);
        out.outLeaf = cashLeafOf(pos.npk, p.usdg, v.payout);
        out.payout = v.payout;
        T.payoutOut += v.payout;
        T.execOut += v.execX;
      }
      out.value = v;
    } else if (kind !== KIND.none) {
      throw new Error(`slot ${i}: bad kind ${kind}`);
    }
    for (const k of Object.keys(priv)) priv[k].push(row[k]);
    pub.inCommit.push(out.inCommit);
    pub.outLeaf.push(out.outLeaf);
    pub.tag.push(out.tag);
    pub.leafIndex.push(out.leafIndex);
    results.push(out);
  });

  const str = (v) => (Array.isArray(v) ? v.map(str) : big(v).toString());
  const input = {
    market: p.market, usdg: p.usdg, price: p.price, fundLong: p.fundLong, fundShort: p.fundShort,
    maxLeverage: p.maxLeverage, openFeeBps: p.openFeeBps, closeFeeBps: p.closeFeeBps, maintBps: p.maintBps,
    execFee: p.execFee, kinds, ...pub, ...T, ...priv,
  };
  return { input: Object.fromEntries(Object.entries(input).map(([k, v]) => [k, str(v)])), slots: results, totals: T, kinds };
}

export const BATCH_TOTALS = [
  "openLong", "openShort", "closeLong", "closeShort", "unitsOpenLong", "unitsOpenShort", "unitsCloseLong",
  "unitsCloseShort", "collateralIn", "feesIn", "collateralOut", "payoutOut", "execOut", "refundOut",
];

/** pubSignals order of perp_batch.circom (57 values). */
export const batchPublicSignals = (input) => [
  input.market, input.usdg, input.price, input.fundLong, input.fundShort, input.maxLeverage, input.openFeeBps,
  input.closeFeeBps, input.maintBps, input.execFee, input.kinds,
  ...input.inCommit, ...input.outLeaf, ...input.tag, ...input.leafIndex,
  ...BATCH_TOTALS.map((k) => input[k]),
];

// ---------------------------------------------------------------------------------------------------- close witness

/**
 * PerpClose(32) input. `pos` = { market, side, size, entry, coll, fund, salt, blinding, leafIndex }; `t` = S.tree(...).
 */
export function closeInput({ keys, pos, t, npkOut, closeSalt, tp = 0n, sl = 0n, extHash }) {
  const npk = S.npkOf(keys.mpk, big(pos.blinding));
  const ph = posHashOf(pos);
  const { pathElements, pathIndices } = t.proof(Number(pos.leafIndex));
  const s = (x) => big(x).toString();
  return {
    root: s(t.root),
    tag: s(tagOf(pos.salt, pos.leafIndex)),
    closeCommit: s(closeCommitOf({ posHash: ph, npkOut, closeSalt, tp, sl })),
    market: s(pos.market),
    extHash: s(extHash),
    ask: s(keys.ask),
    nk: s(keys.nk),
    blinding: s(pos.blinding),
    side: s(pos.side),
    size: s(pos.size),
    entry: s(pos.entry),
    coll: s(pos.coll),
    fund: s(pos.fund),
    salt: s(pos.salt),
    ptp: s(pos.tp ?? 0n),
    psl: s(pos.sl ?? 0n),
    pathElements: pathElements.map(s),
    pathIndices: pathIndices.map(s),
    npkOut: s(npkOut),
    closeSalt: s(closeSalt),
    tp: s(tp),
    sl: s(sl),
    _npk: npk,
  };
}

export const closePublicSignals = (input) => [input.root, input.tag, input.closeCommit, input.market, input.extHash];

// ---------------------------------------------------------------------------------------------------- payloads

// Orders and close requests carry a payload for the operator (the batch settler), encrypted to its BabyJubJub key:
// packPoint(EPK) || ChaCha20-Poly1305(plaintext), key = HKDF(S.x, salt = packPoint(EPK), "calyx/private-perps/payload").
// The operator needs the plaintext to put the order in a batch proof; nobody else can read it.
export const PAYLOAD = { open: 1, close: 2 };
/** Operator ciphertexts: 32 (EPK) + plaintext (111 open, 175 close) + 16 (tag). */
export const OPERATOR_OPEN_BYTES = 159;
export const OPERATOR_CLOSE_BYTES = 223;
/** Owner memo: 32 + 111 + 16, encrypted to the owner's own viewing key so a position can be recovered from chain + seed. */
export const MEMO_BYTES = 159;
/** What the contract checks: operator ciphertext || owner memo. */
export const OPEN_PAYLOAD_BYTES = OPERATOR_OPEN_BYTES + MEMO_BYTES;
export const CLOSE_PAYLOAD_BYTES = OPERATOR_CLOSE_BYTES + MEMO_BYTES;

const be = (x, n) => S.bigToBytesBE(big(x), n);
const rd = (b, o, n) => S.bytesToBigBE(b.subarray(o, o + n));

export function openPlaintext({ market, side, size, coll, npk, salt, limit = 0n, tp = 0n, sl = 0n }) {
  return Buffer.concat([Buffer.from([0x01, PAYLOAD.open]), be(market, 4), be(side, 1), be(size, 8), be(coll, 8), be(npk, 32), be(salt, 32),
    be(limit, 8), be(tp, 8), be(sl, 8)]);
}

/** `ptp` / `psl`: the position's own take-profit / stop-loss; `tp` / `sl`: this close request's triggers. */
export function closePlaintext({ market, side, size, entry, coll, fund, salt, ptp = 0n, psl = 0n, npkOut, closeSalt, tp = 0n, sl = 0n }) {
  return Buffer.concat([
    Buffer.from([0x01, PAYLOAD.close]), be(market, 4), be(side, 1), be(size, 8), be(entry, 8), be(coll, 8), be(fund, 16),
    be(salt, 32), be(ptp, 8), be(psl, 8), be(npkOut, 32), be(closeSalt, 32), be(tp, 8), be(sl, 8),
  ]);
}

export function parsePlaintext(pt) {
  const b = Buffer.from(pt);
  if (b[0] !== 0x01) return null;
  if (b[1] === PAYLOAD.open && b.length === 111)
    return { kind: "open", market: rd(b, 2, 4), side: rd(b, 6, 1), size: rd(b, 7, 8), coll: rd(b, 15, 8), npk: rd(b, 23, 32), salt: rd(b, 55, 32),
      limit: rd(b, 87, 8), tp: rd(b, 95, 8), sl: rd(b, 103, 8) };
  if (b[1] === PAYLOAD.close && b.length === 175)
    return {
      kind: "close", market: rd(b, 2, 4), side: rd(b, 6, 1), size: rd(b, 7, 8), entry: rd(b, 15, 8), coll: rd(b, 23, 8),
      fund: rd(b, 31, 16), salt: rd(b, 47, 32), ptp: rd(b, 79, 8), psl: rd(b, 87, 8), npkOut: rd(b, 95, 32), closeSalt: rd(b, 127, 32),
      tp: rd(b, 159, 8), sl: rd(b, 167, 8),
    };
  return null;
}

const payloadKey = (shared, epk) =>
  Buffer.from(hkdfSync("sha256", S.bigToBytesBE(shared[0]), epk, Buffer.from("calyx/private-perps/payload"), 32));

export function encryptPayload(plaintext, operatorVPK, esk) {
  if (esk <= 0n || esk >= S.L_BJJ) throw new Error("esk out of range");
  const epk = S.packPoint(S.mulPoint(S.BASE8, esk));
  const key = payloadKey(S.mulPoint(operatorVPK, esk), epk);
  const c = createCipheriv("chacha20-poly1305", key, Buffer.alloc(12), { authTagLength: 16 });
  return Buffer.concat([epk, c.update(plaintext), c.final(), c.getAuthTag()]);
}

/** Owner memo of an order: the position's note blinding and salt, and the order (111 bytes). */
export const openMemoPlaintext = ({ posBlinding, salt, market, side, size, coll, limit = 0n, tp = 0n, sl = 0n }) =>
  Buffer.concat([Buffer.from([0x01, 3]), be(posBlinding, 32), be(salt, 32), be(market, 4), be(side, 1), be(size, 8), be(coll, 8),
    be(limit, 8), be(tp, 8), be(sl, 8)]);
/** Owner memo of a close: the payout note's blinding, the close salt, the position's leaf index and triggers (111 bytes). */
export const closeMemoPlaintext = ({ closeBlinding, closeSalt, leafIndex, tp = 0n, sl = 0n }) =>
  Buffer.concat([Buffer.from([0x01, 4]), be(closeBlinding, 32), be(closeSalt, 32), be(leafIndex, 5), be(tp, 8), be(sl, 8), Buffer.alloc(24)]);

export function parseMemo(pt) {
  const b = Buffer.from(pt);
  if (b.length !== 111 || b[0] !== 0x01) return null;
  if (b[1] === 3) return { kind: "open", posBlinding: rd(b, 2, 32), salt: rd(b, 34, 32), market: rd(b, 66, 4), side: rd(b, 70, 1), size: rd(b, 71, 8), coll: rd(b, 79, 8),
    limit: rd(b, 87, 8), tp: rd(b, 95, 8), sl: rd(b, 103, 8) };
  if (b[1] === 4) return { kind: "close", closeBlinding: rd(b, 2, 32), closeSalt: rd(b, 34, 32), leafIndex: rd(b, 66, 5), tp: rd(b, 71, 8), sl: rd(b, 79, 8) };
  return null;
}

function seal(plaintext, VPK, esk, info) {
  if (esk <= 0n || esk >= S.L_BJJ) throw new Error("esk out of range");
  const epk = S.packPoint(S.mulPoint(S.BASE8, esk));
  const key = Buffer.from(hkdfSync("sha256", S.bigToBytesBE(S.mulPoint(VPK, esk)[0]), epk, Buffer.from(info), 32));
  const c = createCipheriv("chacha20-poly1305", key, Buffer.alloc(12), { authTagLength: 16 });
  return Buffer.concat([epk, c.update(plaintext), c.final(), c.getAuthTag()]);
}

function open(ct, vsk, info) {
  const b = Buffer.from(ct);
  if (b.length < 48) return null;
  const EPK = S.unpackPoint(b.subarray(0, 32));
  if (!EPK) return null;
  const key = Buffer.from(hkdfSync("sha256", S.bigToBytesBE(S.mulPoint(EPK, vsk)[0]), b.subarray(0, 32), Buffer.from(info), 32));
  try {
    const d = createDecipheriv("chacha20-poly1305", key, Buffer.alloc(12), { authTagLength: 16 });
    d.setAuthTag(b.subarray(-16));
    return Buffer.concat([d.update(b.subarray(32, -16)), d.final()]);
  } catch {
    return null;
  }
}

export const encryptMemo = (plaintext, ownerVPK, esk) => seal(plaintext, ownerVPK, esk, "calyx/private-perps/memo");
/** The owner's memo from a full payload (its last MEMO_BYTES), or null when it is not for `vsk`. */
export function decryptMemo(payload, ownerVsk) {
  const b = Buffer.from(payload);
  if (b.length < MEMO_BYTES) return null;
  const pt = open(b.subarray(b.length - MEMO_BYTES), ownerVsk, "calyx/private-perps/memo");
  return pt ? parseMemo(pt) : null;
}

/** The operator's part of a payload: a full payload (operator || memo) or the operator ciphertext alone. */
const operatorPart = (b) =>
  b.length === OPEN_PAYLOAD_BYTES || b.length === CLOSE_PAYLOAD_BYTES ? b.subarray(0, b.length - MEMO_BYTES) : b;

export function decryptPayload(ciphertext, operatorVsk) {
  const b = operatorPart(Buffer.from(ciphertext));
  if (b.length < 48) return null;
  const EPK = S.unpackPoint(b.subarray(0, 32));
  if (!EPK) return null;
  const key = payloadKey(S.mulPoint(EPK, operatorVsk), b.subarray(0, 32));
  try {
    const d = createDecipheriv("chacha20-poly1305", key, Buffer.alloc(12), { authTagLength: 16 });
    d.setAuthTag(b.subarray(-16));
    return parsePlaintext(Buffer.concat([d.update(b.subarray(32, -16)), d.final()]));
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------------------------------- extHash

export const EXT_DOMAIN = keccak256(toBytes("calyx-private-perps/ext"));
export const EXT_KIND = { transfer: 1, withdraw: 2, open: 3, close: 4 };
const hashBytes = (b) => keccak256(typeof b === "string" ? b : S.bytesToHex(b));

function ext(chainId, perps, kind, types, values) {
  const enc = encodeAbiParameters(
    [{ type: "bytes32" }, { type: "uint256" }, { type: "address" }, { type: "uint8" }, ...types.map((type) => ({ type }))],
    [EXT_DOMAIN, big(chainId), getAddress(perps), kind, ...values],
  );
  return BigInt(keccak256(enc)) >> 3n;
}

export const extHashTransfer = ({ chainId, perps, relayer, fee, ct0, ct1 }) =>
  ext(chainId, perps, EXT_KIND.transfer, ["address", "uint256", "bytes32", "bytes32"], [getAddress(relayer), big(fee), hashBytes(ct0), hashBytes(ct1)]);

export const extHashWithdraw = ({ chainId, perps, recipient, relayer, fee, ct0, ct1 }) =>
  ext(chainId, perps, EXT_KIND.withdraw, ["address", "address", "uint256", "bytes32", "bytes32"],
    [getAddress(recipient), getAddress(relayer), big(fee), hashBytes(ct0), hashBytes(ct1)]);

export const extHashOpen = ({ chainId, perps, market, relayer, fee, ct0, payload }) =>
  ext(chainId, perps, EXT_KIND.open, ["uint256", "address", "uint256", "bytes32", "bytes32"],
    [big(market), getAddress(relayer), big(fee), hashBytes(ct0), hashBytes(payload)]);

export const extHashClose = ({ chainId, perps, market, relayer, payload }) =>
  ext(chainId, perps, EXT_KIND.close, ["uint256", "address", "bytes32"], [big(market), getAddress(relayer), hashBytes(payload)]);

/** Deterministic field element for fixtures and tests (never for real notes). */
export const det = (label) => BigInt(keccak256(toBytes(`calyx-private-perps/test/${label}`))) % F;
export const detScalar = (label) => (BigInt(keccak256(toBytes(`calyx-private-perps/test/${label}`))) % (S.L_BJJ - 1n)) + 1n;

/** The 8 Groth16 words (a, b with coordinates swapped for the precompile, c) for the perps verifiers. */
export const groth16Words = (proof) =>
  [proof.pi_a[0], proof.pi_a[1], proof.pi_b[0][1], proof.pi_b[0][0], proof.pi_b[1][1], proof.pi_b[1][0], proof.pi_c[0], proof.pi_c[1]].map(
    (x) => BigInt(x).toString(),
  );

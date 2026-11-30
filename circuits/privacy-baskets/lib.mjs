// Privacy Baskets reference helpers for Node (circuit tests, fixtures, benchmarks, services). Implements
// docs/privacy-baskets/02-formats.md (SPEC_VERSION 1.0.0): keys, notes, Poseidon(1..3), the depth-20 tree, BabyJubJub,
// note encryption, extHash and the Spend witness input. Adapted from Shield V2's lib.mjs with every domain tag renamed.
// packages/sdk/src/privacy-baskets is its browser twin; both check the shared fixture file.
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { createCipheriv, createDecipheriv, hkdfSync } from "node:crypto";
import { encodeAbiParameters, keccak256, toBytes, getAddress } from "viem";

const here = dirname(fileURLToPath(import.meta.url));

export const SPEC_VERSION = "1.0.0";
export const F = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
export const L_BJJ = 2736030358979909402780800718157159386076813972158567259200215660948447373041n;
export const LEVELS = 20;
export const USDG = "0x5fc5360D0400a0Fd4f2af552ADD042D716F1d168";
export const USDG_ID = BigInt(USDG);
export const AMOUNT_BITS = 96n;
export const CIPHERTEXT_BYTES = 114;
export const SALT = "calyx/privacy-baskets/v1";

const mod = (x, m = F) => ((x % m) + m) % m;

// ---------------------------------------------------------------------------------------------------- bytes

export const hexToBytes = (h) => Buffer.from(h.replace(/^0x/, ""), "hex");
export const bytesToHex = (b) => "0x" + Buffer.from(b).toString("hex");
export const bytesToBigBE = (b) => (b.length ? BigInt("0x" + Buffer.from(b).toString("hex")) : 0n);
export function bigToBytesBE(x, len = 32) {
  const h = x.toString(16).padStart(len * 2, "0");
  if (h.length > len * 2) throw new Error("value too large");
  return Buffer.from(h, "hex");
}
const bigToBytesLE = (x, len = 32) => Buffer.from(bigToBytesBE(x, len)).reverse();
const bytesToBigLE = (b) => bytesToBigBE(Buffer.from(b).reverse());

// ---------------------------------------------------------------------------------------------------- Poseidon

// Reference permutation of circomlib poseidon_old.circom with the constants of poseidon_constants_old.circom, read from
// the installed circomlib so nothing is copied by hand. circomlib's optimized Poseidon(n) computes the same function;
// the circuit tests check that on every hash the circuit makes.
const N_ROUNDS_F = 8;
const N_ROUNDS_P = [56, 57, 56, 60, 60, 63, 64, 63, 60, 66, 60, 65, 70, 60, 64, 68];
const CONST_SRC = join(here, "..", "..", "node_modules", "circomlib", "circuits", "poseidon_constants_old.circom");
let constText;
const constCache = {};

function readConsts(name, t) {
  constText ??= readFileSync(CONST_SRC, "utf8");
  const start = constText.indexOf(`function ${name}(t)`);
  const end = constText.indexOf("function ", start + 10);
  const sec = constText.slice(start, end === -1 ? undefined : end);
  const m = sec.match(new RegExp(`t\\s*==\\s*${t}\\)\\s*\\{\\s*return\\s*(\\[[\\s\\S]*?\\])\\s*;`));
  if (!m) throw new Error(`no ${name} for t=${t}`);
  return m[1];
}

function consts(t) {
  if (constCache[t]) return constCache[t];
  const num = (s) => BigInt(s);
  const C = readConsts("POSEIDON_C", t).match(/0x[0-9a-fA-F]+|\d+/g).map(num);
  const M = readConsts("POSEIDON_M", t)
    .slice(1, -1)
    .split("]")
    .map((r) => r.match(/0x[0-9a-fA-F]+|\d+/g))
    .filter(Boolean)
    .map((r) => r.map(num));
  const rounds = N_ROUNDS_F + N_ROUNDS_P[t - 2];
  if (C.length !== t * rounds || M.length !== t || M.some((r) => r.length !== t)) throw new Error(`bad constants t=${t}`);
  return (constCache[t] = { C, M, rounds });
}

const pow5 = (x) => {
  const x2 = (x * x) % F;
  return (((x2 * x2) % F) * x) % F;
};

/** circomlib Poseidon(n), n = inputs.length (1..3 used here). */
export function poseidon(inputs) {
  const t = inputs.length + 1;
  const { C, M, rounds } = consts(t);
  const half = N_ROUNDS_F / 2;
  let s = [0n, ...inputs.map((x) => mod(BigInt(x)))];
  for (let r = 0; r < rounds; r++) {
    s = s.map((x, i) => (x + C[r * t + i]) % F);
    if (r < half || r >= rounds - half) s = s.map(pow5);
    else s[0] = pow5(s[0]);
    s = M.map((row) => row.reduce((acc, m, j) => (acc + m * s[j]) % F, 0n));
  }
  return s[0];
}

// ---------------------------------------------------------------------------------------------------- BabyJubJub

const A = 168700n;
const D = 168696n;
export const BASE8 = [
  5299619240641551281634865583518297030282874472190772894086521144482721001553n,
  16950150798460657717958625567821834550301663161624707787222815936182638968203n,
];
const inv = (x) => {
  let [a, b, u, v] = [mod(x), F, 1n, 0n];
  while (a !== 0n) {
    const q = b / a;
    [a, b, u, v] = [b - q * a, a, v - q * u, u];
  }
  if (b !== 1n) throw new Error("not invertible");
  return mod(v);
};

export function addPoint([x1, y1], [x2, y2]) {
  const k = (D * ((x1 * x2) % F) % F) * ((y1 * y2) % F) % F;
  const x3 = ((x1 * y2 + y1 * x2) % F) * inv(1n + k) % F;
  const y3 = mod((y1 * y2 - A * x1 * x2) % F) * inv(mod(1n - k)) % F;
  return [x3, y3];
}

export function mulPoint(p, e) {
  let r = [0n, 1n];
  let q = p;
  for (let k = BigInt(e); k > 0n; k >>= 1n) {
    if (k & 1n) r = addPoint(r, q);
    q = addPoint(q, q);
  }
  return r;
}

export const onCurve = ([x, y]) => {
  const x2 = (x * x) % F;
  const y2 = (y * y) % F;
  return mod(A * x2 + y2 - 1n - D * ((x2 * y2) % F)) === 0n;
};

const HALF = (F - 1n) / 2n;

/** circomlibjs babyJub.packPoint: y little-endian, top bit = x > (p - 1) / 2. */
export function packPoint([x, y]) {
  const b = bigToBytesLE(y);
  if (x > HALF) b[31] |= 0x80;
  return b;
}

function sqrt(n) {
  // Tonelli-Shanks for p - 1 = 2^28 * Q.
  n = mod(n);
  if (n === 0n) return 0n;
  const pw = (b, e) => {
    let r = 1n;
    for (b = mod(b); e > 0n; e >>= 1n, b = (b * b) % F) if (e & 1n) r = (r * b) % F;
    return r;
  };
  if (pw(n, HALF) !== 1n) return null;
  let q = F - 1n;
  let s = 0n;
  while ((q & 1n) === 0n) {
    q >>= 1n;
    s++;
  }
  let z = 2n;
  while (pw(z, HALF) !== F - 1n) z++;
  let [m, c, t, r] = [s, pw(z, q), pw(n, q), pw(n, (q + 1n) / 2n)];
  while (t !== 1n) {
    let i = 0n;
    for (let t2 = t; t2 !== 1n; t2 = (t2 * t2) % F) i++;
    const b = pw(c, 1n << (m - i - 1n));
    [m, c, t, r] = [i, (b * b) % F, (t * b * b) % F, (r * b) % F];
  }
  return r;
}

/** circomlibjs babyJub.unpackPoint, plus the subgroup check the app requires (02-formats.md s1.5). */
export function unpackPoint(buf) {
  const b = Buffer.from(buf);
  if (b.length !== 32) return null;
  const sign = (b[31] & 0x80) !== 0;
  b[31] &= 0x7f;
  const y = bytesToBigLE(b);
  if (y >= F) return null;
  const y2 = (y * y) % F;
  let x = sqrt(mod(1n - y2) * inv(mod(A - D * y2)) % F);
  if (x === null) return null;
  if (x > HALF) x = F - x;
  if (sign) x = mod(-x);
  const p = [x, y];
  if (!onCurve(p)) return null;
  const o = mulPoint(p, L_BJJ);
  if (o[0] !== 0n || o[1] !== 1n) return null;
  return p;
}

// ---------------------------------------------------------------------------------------------------- keys

const hkdf = (ikm, salt, info, len) => Buffer.from(hkdfSync("sha256", ikm, Buffer.from(salt), Buffer.from(info), len));

const SECP_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const MAGIC_6492 = "6492".repeat(16);

/** 02-formats.md s1.2. Accepts hex or bytes; returns bytes. */
export function sigMaterial(sigIn) {
  let sig = typeof sigIn === "string" ? hexToBytes(sigIn) : Buffer.from(sigIn);
  if (sig.length >= 32 && sig.subarray(-32).toString("hex") === MAGIC_6492) {
    const body = sig.subarray(0, -32);
    // abi.decode(body, (address, bytes, bytes)): head words, then the third value is the inner signature.
    const off = Number(bytesToBigBE(body.subarray(64, 96)));
    const len = Number(bytesToBigBE(body.subarray(off, off + 32)));
    sig = body.subarray(off + 32, off + 32 + len);
  }
  if (sig.length === 65) {
    let s = bytesToBigBE(sig.subarray(32, 64));
    if (s > SECP_N / 2n) s = SECP_N - s;
    return Buffer.concat([sig.subarray(0, 32), bigToBytesBE(s)]);
  }
  if (sig.length === 64) {
    const s = bytesToBigBE(sig.subarray(32, 64)) & ((1n << 255n) - 1n);
    return Buffer.concat([sig.subarray(0, 32), bigToBytesBE(s)]);
  }
  return sig;
}

export const seedFromSignature = (sig) => hkdf(sigMaterial(sig), SALT, "seed", 32);

/** 02-formats.md s1.4. */
export function deriveKeys(seed) {
  const k = (label, m) => bytesToBigBE(hkdf(seed, SALT, label, 64)) % m;
  const ask = k("ask", F);
  const nk = k("nk", F);
  const vsk = k("vsk", L_BJJ);
  if (vsk === 0n) throw new Error("vsk is 0");
  const ak = poseidon([ask]);
  const mpk = poseidon([ak, nk]);
  const VPK = mulPoint(BASE8, vsk);
  return { ask, nk, vsk, ak, mpk, VPK };
}

// bech32m (BIP 350), no length limit.
const CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
function polymod(values) {
  const G = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
  let chk = 1;
  for (const v of values) {
    const b = chk >>> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (let i = 0; i < 5; i++) if ((b >>> i) & 1) chk ^= G[i];
  }
  return chk >>> 0;
}
const hrpExpand = (hrp) => [...[...hrp].map((c) => c.charCodeAt(0) >> 5), 0, ...[...hrp].map((c) => c.charCodeAt(0) & 31)];
function toWords(bytes) {
  const out = [];
  let acc = 0;
  let bits = 0;
  for (const b of bytes) {
    acc = (acc << 8) | b;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out.push((acc >> bits) & 31);
    }
  }
  if (bits > 0) out.push((acc << (5 - bits)) & 31);
  return out;
}
export function bech32m(hrp, bytes) {
  const words = toWords(bytes);
  const pm = polymod([...hrpExpand(hrp), ...words, 0, 0, 0, 0, 0, 0]) ^ 0x2bc830a3;
  const chk = [0, 1, 2, 3, 4, 5].map((i) => (pm >>> (5 * (5 - i))) & 31);
  return hrp + "1" + [...words, ...chk].map((w) => CHARSET[w]).join("");
}

/** 02-formats.md s1.5. */
/** Viewing key string, 02-formats.md s1.3: bech32m `calyxbasketview`, 0x01 || mpk || nk || vsk. */
export const viewingKeyString = ({ mpk, nk, vsk }) =>
  bech32m("calyxbasketview", Buffer.concat([Buffer.from([0x01]), bigToBytesBE(mpk), bigToBytesBE(nk), bigToBytesBE(vsk)]));

// ---------------------------------------------------------------------------------------------------- notes

export const npkOf = (mpk, blinding) => poseidon([mpk, blinding]);
export const commitmentOf = (npk, assetId, amount) => poseidon([npk, BigInt(assetId), BigInt(amount)]);
export const nullifierOf = (nk, commitment, leafIndex) => poseidon([nk, commitment, BigInt(leafIndex)]);
export const assetIdOf = (token) => BigInt(token);

// ---------------------------------------------------------------------------------------------------- tree

export const ZERO_VALUE = BigInt(keccak256(toBytes("calyx-privacy-baskets"))) % F;
let zerosCache;
export function zeros() {
  if (zerosCache) return zerosCache;
  const z = [ZERO_VALUE];
  for (let i = 1; i <= LEVELS; i++) z.push(poseidon([z[i - 1], z[i - 1]]));
  return (zerosCache = z);
}

/** Append-only tree over `leaves` (leaf i = i-th NoteCommitted). proof(i) gives the path of leaf i. */
export function tree(leaves) {
  const z = zeros();
  const layers = [leaves.map(BigInt)];
  for (let l = 0; l < LEVELS; l++) {
    const prev = layers[l];
    const next = [];
    for (let i = 0; i < prev.length; i += 2) next.push(poseidon([prev[i], i + 1 < prev.length ? prev[i + 1] : z[l]]));
    layers.push(next);
  }
  const root = layers[LEVELS][0] ?? z[LEVELS];
  const proof = (index) => {
    const pathElements = [];
    const pathIndices = [];
    let idx = index;
    for (let l = 0; l < LEVELS; l++) {
      const sib = idx ^ 1;
      pathElements.push(sib < layers[l].length ? layers[l][sib] : z[l]);
      pathIndices.push(idx & 1);
      idx >>= 1;
    }
    return { pathElements, pathIndices };
  };
  return { root, proof, leaves: layers[0] };
}

/** Root from a leaf and its path, as the circuit computes it. */
export function rootFromPath(leaf, pathElements, pathIndices) {
  let node = BigInt(leaf);
  for (let l = 0; l < pathElements.length; l++)
    node = pathIndices[l] ? poseidon([pathElements[l], node]) : poseidon([node, pathElements[l]]);
  return node;
}

// ---------------------------------------------------------------------------------------------------- encryption

/** 66-byte plaintext, 02-formats.md s4.1. kind 0 note, 1 order memo. */
export function plaintextOf({ kind = 0, assetId, amount, blinding }) {
  return Buffer.concat([
    Buffer.from([0x01, kind]),
    bigToBytesBE(BigInt(assetId), 20),
    bigToBytesBE(BigInt(amount), 12),
    bigToBytesBE(BigInt(blinding), 32),
  ]);
}

export function parsePlaintext(pt) {
  if (pt.length !== 66 || pt[0] !== 0x01) return null;
  return {
    kind: pt[1],
    assetId: bytesToBigBE(pt.subarray(2, 22)),
    amount: bytesToBigBE(pt.subarray(22, 34)),
    blinding: bytesToBigBE(pt.subarray(34, 66)),
  };
}

function noteKey(sharedPoint, epkPacked) {
  // ikm = S.x as 32 bytes (big-endian, the file's default), salt = packPoint(EPK).
  return hkdf(bigToBytesBE(sharedPoint[0]), epkPacked, "calyx/privacy-baskets/note", 32);
}

/** 114-byte ciphertext: packPoint(EPK) || ChaCha20-Poly1305(plaintext). `esk` in [1, L_BJJ). */
export function encrypt(plaintext, VPK, esk) {
  if (esk <= 0n || esk >= L_BJJ) throw new Error("esk out of range");
  const EPK = mulPoint(BASE8, esk);
  const epk = packPoint(EPK);
  const key = noteKey(mulPoint(VPK, esk), epk);
  const c = createCipheriv("chacha20-poly1305", key, Buffer.alloc(12), { authTagLength: 16 });
  const ct = Buffer.concat([c.update(plaintext), c.final(), c.getAuthTag()]);
  return Buffer.concat([epk, ct]);
}

/** Returns the 66-byte plaintext, or null when the ciphertext is not for `vsk`. */
export function decrypt(ciphertext, vsk) {
  const b = Buffer.from(ciphertext);
  if (b.length !== CIPHERTEXT_BYTES) return null;
  const EPK = unpackPoint(b.subarray(0, 32));
  if (!EPK) return null;
  const key = noteKey(mulPoint(EPK, vsk), b.subarray(0, 32));
  try {
    const d = createDecipheriv("chacha20-poly1305", key, Buffer.alloc(12), { authTagLength: 16 });
    d.setAuthTag(b.subarray(-16));
    return Buffer.concat([d.update(b.subarray(32, -16)), d.final()]);
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------------------------------- extHash

export const EXT_DOMAIN = keccak256(toBytes("calyx-privacy-baskets/ext"));
export const KIND = { order: 1, withdraw: 2, merge: 3 };
const hashCt = (ct) => keccak256(typeof ct === "string" ? ct : bytesToHex(ct));

function ext(chainId, pool, kind, types, values) {
  const enc = encodeAbiParameters(
    [{ type: "bytes32" }, { type: "uint256" }, { type: "address" }, { type: "uint8" }, ...types.map((type) => ({ type }))],
    [EXT_DOMAIN, BigInt(chainId), getAddress(pool), kind, ...values],
  );
  return BigInt(keccak256(enc)) >> 3n;
}

export const extHashOrder = ({ chainId, vault, basketId, npkOut, memo, relayer, fee, ct0, ct1 }) =>
  ext(
    chainId,
    vault,
    KIND.order,
    ["uint256", "uint256", "bytes32", "address", "uint256", "bytes32", "bytes32"],
    [BigInt(basketId), BigInt(npkOut), hashCt(memo), getAddress(relayer), BigInt(fee), hashCt(ct0), hashCt(ct1)],
  );

export const extHashWithdraw = ({ chainId, vault, recipient, toEth, minEthOut, amount, ethRoute = "0x", relayer, fee, ct0, ct1 }) =>
  ext(
    chainId,
    vault,
    KIND.withdraw,
    ["address", "bool", "uint256", "uint256", "bytes32", "address", "uint256", "bytes32", "bytes32"],
    [getAddress(recipient), Boolean(toEth), BigInt(minEthOut), BigInt(amount), keccak256(ethRoute), getAddress(relayer), BigInt(fee), hashCt(ct0), hashCt(ct1)],
  );

export const extHashMerge = ({ chainId, vault, relayer, fee, ct0, ct1 }) =>
  ext(chainId, vault, KIND.merge, ["address", "uint256", "bytes32", "bytes32"], [getAddress(relayer), BigInt(fee), hashCt(ct0), hashCt(ct1)]);

// ---------------------------------------------------------------------------------------------------- witness

/**
 * Spend input (02-formats.md s5). Note 0 carries `publicAsset`, note 1 carries USDG.
 * `inputs[i]` is { amount, blinding, leafIndex } for a real note (path read from `t`), or { amount: 0n, blinding } for a
 * dummy. `outputs[j]` is { npk, amount }. Every public signal is computed from the private data, so a test can override
 * any field afterwards.
 */
export function spendInput({ keys, publicAsset, inputs, outputs, publicAmount, fee, extHash, t, sameAsset = false }) {
  const assets = [BigInt(publicAsset), sameAsset ? BigInt(publicAsset) : USDG_ID];
  const ins = inputs.map((n, i) => {
    const npk = npkOf(keys.mpk, n.blinding);
    const commitment = commitmentOf(npk, assets[i], n.amount);
    const real = n.leafIndex !== undefined;
    const path = real ? t.proof(n.leafIndex) : { pathElements: zeros().slice(0, LEVELS), pathIndices: Array(LEVELS).fill(0) };
    const leafIndex = real ? n.leafIndex : 0;
    return { ...path, commitment, nullifier: nullifierOf(keys.nk, commitment, leafIndex) };
  });
  const s = (x) => BigInt(x).toString();
  return {
    root: s(t.root),
    nullifier: ins.map((i) => s(i.nullifier)),
    commitmentOut: outputs.map((o, j) => s(commitmentOf(o.npk, assets[j], o.amount))),
    publicAsset: s(publicAsset),
    publicAmount: s(publicAmount),
    fee: s(fee),
    extHash: s(extHash),
    ask: s(keys.ask),
    nk: s(keys.nk),
    inAmount: inputs.map((n) => s(n.amount)),
    inBlinding: inputs.map((n) => s(n.blinding)),
    inPathElements: ins.map((i) => i.pathElements.map(s)),
    inPathIndices: ins.map((i) => i.pathIndices.map(s)),
    outNpk: outputs.map((o) => s(o.npk)),
    outAmount: outputs.map((o) => s(o.amount)),
    sameAsset: sameAsset ? "1" : "0",
  };
}

/** pubSignals order of 02-formats.md s5. */
export const publicSignalsOf = (input) => [
  input.root,
  ...input.nullifier,
  ...input.commitmentOut,
  input.publicAsset,
  input.publicAmount,
  input.fee,
  input.extHash,
];

/** Deterministic field element for fixtures and tests (never for real notes). */
export const det = (label) => BigInt(keccak256(toBytes(`calyx-privacy-baskets/test/${label}`))) % F;
export const detScalar = (label) => (BigInt(keccak256(toBytes(`calyx-privacy-baskets/test/${label}`))) % (L_BJJ - 1n)) + 1n;

/** The 24 proof words the PLONK verifier takes, from snarkjs `plonk.exportSolidityCallData` (first array). */
export function plonkWords(callData) {
  const words = JSON.parse("[" + callData.replace(/\]\s*\[/, "],[") + "]")[0];
  if (words.length !== 24) throw new Error("expected 24 PLONK proof words");
  return words.map((x) => BigInt(x).toString());
}

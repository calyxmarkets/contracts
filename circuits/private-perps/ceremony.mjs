// Groth16 phase-2 ceremony for the two Private Perps circuits, PerpBatch(8) and PerpClose(32)
// (circuits/private-perps/README.md, SPEC 1.0.0). Same procedure as the Shield ceremony (circuits/shield-pool/
// ceremony.mjs), run for both circuits at once so every contributor contributes to both keys in one session:
// phase 1 is the Perpetual Powers of Tau file ppot_0080_16.ptau; phase 2 is at least three contributions from fresh OS
// randomness in separate sessions, then a beacon over the hash of a Robinhood Chain (4663) block announced before the
// last contribution. Each key is sound as long as one contributor destroyed their randomness.
//
// Run from the contracts folder, after `node circuits/private-perps/build.mjs`:
//   node circuits/private-perps/ceremony.mjs init
//   node circuits/private-perps/ceremony.mjs contribute --name "<who>"     (three times, three sessions)
//   node circuits/private-perps/ceremony.mjs announce [--blocks 6000]      (before the last contribution)
//   node circuits/private-perps/ceremony.mjs beacon                        (once the announced block exists)
//   node circuits/private-perps/ceremony.mjs verify
//   node circuits/private-perps/ceremony.mjs finalize                      production verifiers into src/private-perps,
//                                                                         keys, CEREMONY.md
//   node circuits/private-perps/ceremony.mjs dev --dir <d>                 throwaway run (tests, local development);
//                                                                         its verifiers say DEVELOPMENT_KEY = true
import { randomBytes, createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { closeSync, copyFileSync, createReadStream, existsSync, mkdirSync, openSync, readFileSync, unlinkSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import * as snarkjs from "snarkjs";
import { keccak256, toBytes } from "viem";

const here = dirname(fileURLToPath(import.meta.url));
const contracts = join(here, "..", "..");
const web = join(here, "keys");
const WIN = process.platform === "win32";
const snarkjsBin = join(contracts, "node_modules", ".bin", WIN ? "snarkjs.cmd" : "snarkjs");
export const PTAU_SHA256 = "ed3622a7c79b0b49aadd134ebbc5b77df8c8c59bccebdfd0d9bf2c1a51561cf9";
export const ptau = process.env.PTAU ?? join(process.env.HOME, ".cache", "zk", "ppot_0080_16.ptau");
const RPC = process.env.RPC_4663 ?? "https://robinhood-rpc.publicnode.com";
const MIN_CONTRIBUTIONS = 3;
const BEACON_ITERATIONS = 10;
export const CIRCUITS = [
  { name: "perp_batch", contract: "PerpBatch", publics: 57, desc: "PerpBatch(8)" },
  { name: "perp_close", contract: "PerpClose", publics: 5, desc: "PerpClose(32)" },
];

const arg = (name, fallback) => {
  const i = process.argv.indexOf(`--${name}`);
  return i > 0 ? process.argv[i + 1] : fallback;
};
const DEFAULT_DIR = join(process.env.HOME, ".cache", "zk", "calyx-private-perps-ceremony");
const hex = (u8) => "0x" + Buffer.from(u8).toString("hex");
const now = () => new Date().toISOString();

export const sha256 = (file) =>
  new Promise((ok, fail) => {
    const h = createHash("sha256");
    createReadStream(file).on("data", (d) => h.update(d)).on("end", () => ok(h.digest("hex"))).on("error", fail);
  });

function paths(dir) {
  const d = resolve(dir);
  return {
    dir: d,
    transcript: join(d, "transcript.json"),
    r1cs: (c) => join(d, `${c}.r1cs`),
    zkey: (c, n) => join(d, `${c}_${String(n).padStart(4, "0")}.zkey`),
  };
}

const load = (p) => JSON.parse(readFileSync(p.transcript, "utf8"));
const save = (p, t) => writeFileSync(p.transcript, JSON.stringify(t, null, 2) + "\n");
const lastIndex = (t) => Math.max(...t.steps.filter((s) => "index" in s).map((s) => s.index));

async function rpc(method, params) {
  const r = await fetch(RPC, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }) });
  const j = await r.json();
  if (j.error) throw new Error(`${method}: ${j.error.message}`);
  return j.result;
}

export async function init(dir) {
  const p = paths(dir);
  if (existsSync(p.transcript)) throw new Error(`${p.dir} already holds a ceremony`);
  if ((await sha256(ptau)) !== PTAU_SHA256) throw new Error("ptau sha256 mismatch");
  mkdirSync(p.dir, { recursive: true });
  const r1cs = {};
  const zkeys = {};
  for (const c of CIRCUITS) {
    const src = join(here, "build", `${c.name}.r1cs`);
    if (!existsSync(src)) throw new Error(`no ${c.name}.r1cs: run build.mjs first`);
    copyFileSync(src, p.r1cs(c.name));
    await snarkjs.zKey.newZKey(p.r1cs(c.name), ptau, p.zkey(c.name, 0));
    r1cs[c.name] = await sha256(p.r1cs(c.name));
    zkeys[c.name] = await sha256(p.zkey(c.name, 0));
  }
  save(p, {
    circuits: CIRCUITS.map((c) => `circuits/private-perps/${c.name}.circom, ${c.desc}`),
    r1csSha256: r1cs,
    ptau: "ppot_0080_16.ptau",
    ptauSha256: PTAU_SHA256,
    steps: [{ step: "init", index: 0, at: now(), zkeySha256: zkeys }],
  });
  console.log(`init ok: ${p.dir}`);
}

export async function contribute(dir, name) {
  if (!name) throw new Error("--name required");
  const p = paths(dir);
  if (load(p).steps.some((s) => s.step === "beacon")) throw new Error("ceremony already closed by the beacon");
  const lock = join(p.dir, "contribution.lock");
  closeSync(openSync(lock, "wx"));
  try {
    const t = load(p);
    const n = lastIndex(t);
    const prev = t.steps.find((s) => s.index === n).zkeySha256;
    const hashes = {};
    const zkeys = {};
    for (const c of CIRCUITS) {
      if (existsSync(p.zkey(c.name, n + 1))) throw new Error(`${c.name} zkey ${n + 1} already exists`);
      if ((await sha256(p.zkey(c.name, n))) !== prev[c.name]) throw new Error(`${c.name} zkey ${n} changed since it was written`);
      // Fresh OS randomness per circuit, held only in this process.
      hashes[c.name] = hex(await snarkjs.zKey.contribute(p.zkey(c.name, n), p.zkey(c.name, n + 1), name, randomBytes(64).toString("hex")));
      zkeys[c.name] = await sha256(p.zkey(c.name, n + 1));
    }
    t.steps.push({ step: "contribute", index: n + 1, name, at: now(), contributionHash: hashes, zkeySha256: zkeys });
    save(p, t);
    console.log(`contribution ${n + 1} by ${name}`, hashes);
  } finally {
    unlinkSync(lock);
  }
}

export async function announce(dir, blocks = 6000) {
  const p = paths(dir);
  const t = load(p);
  if (t.steps.some((s) => s.step === "announce")) throw new Error("beacon height already announced");
  const chainId = Number(await rpc("eth_chainId", []));
  if (chainId !== 4663) throw new Error(`RPC is chain ${chainId}, not 4663`);
  const head = Number(await rpc("eth_blockNumber", []));
  t.steps.push({ step: "announce", at: now(), chainId, headAtAnnouncement: head, beaconHeight: head + Number(blocks) });
  save(p, t);
  console.log(`beacon height ${head + Number(blocks)}`);
}

export async function beacon(dir, { hash, name } = {}) {
  const p = paths(dir);
  const t = load(p);
  const a = t.steps.find((s) => s.step === "announce");
  let block = null;
  if (!hash) {
    if (!a) throw new Error("no announced beacon height");
    const b = await rpc("eth_getBlockByNumber", ["0x" + a.beaconHeight.toString(16), false]);
    if (!b) throw new Error(`block ${a.beaconHeight} does not exist yet`);
    hash = b.hash;
    block = { number: a.beaconHeight, hash: b.hash, timestamp: Number(b.timestamp) };
  }
  const n = lastIndex(t);
  const hashes = {};
  const zkeys = {};
  for (const c of CIRCUITS) {
    hashes[c.name] = hex(await snarkjs.zKey.beacon(p.zkey(c.name, n), p.zkey(c.name, n + 1), name ?? "beacon", hash.slice(2), BEACON_ITERATIONS));
    zkeys[c.name] = await sha256(p.zkey(c.name, n + 1));
  }
  t.steps.push({ step: "beacon", index: n + 1, at: now(), beaconHash: hash, block, iterations: BEACON_ITERATIONS, contributionHash: hashes, zkeySha256: zkeys });
  save(p, t);
  console.log(`beacon ${n + 1} over ${hash}`);
}

export async function verify(dir) {
  const p = paths(dir);
  const t = load(p);
  for (const c of CIRCUITS) {
    if (!(await snarkjs.zKey.verifyFromR1cs(p.r1cs(c.name), ptau, p.zkey(c.name, lastIndex(t))))) throw new Error(`${c.name} zkey does not verify`);
  }
  console.log("zkey verify OK (both circuits)");
}

function checkTranscript(t, { dev }) {
  const contributions = t.steps.filter((s) => s.step === "contribute");
  const b = t.steps.at(-1);
  if (b?.step !== "beacon") throw new Error("the last step must be the beacon");
  if (dev) return;
  if (contributions.length < MIN_CONTRIBUTIONS) throw new Error(`${contributions.length} contributions, need ${MIN_CONTRIBUTIONS}`);
  const ai = t.steps.findIndex((s) => s.step === "announce");
  const lastC = t.steps.lastIndexOf(contributions.at(-1));
  if (ai < 0 || ai > lastC) throw new Error("the beacon height must be announced before the last contribution");
  if (!b.block || b.block.number !== t.steps[ai].beaconHeight) throw new Error("beacon is not over the announced block");
  if (b.block.timestamp * 1000 <= Date.parse(contributions.at(-1).at)) throw new Error("beacon block is older than the last contribution");
}

/** Generated verifier, renamed, plus the adapter that gives the perps contract a fixed 8-word ABI. */
export function verifierSources(generated, c, { dev }) {
  const g16 = `${c.contract}Groth16Verifier`;
  const verifier = generated
    .replace(/pragma solidity [^;]+;/, "pragma solidity 0.8.26;")
    .replace(
      /contract Groth16Verifier \{/,
      `/// @notice GENERATED by snarkjs 0.7.5 (\`zkey export solidityverifier\`) from circuits/private-perps/${c.name}.circom.\n` +
        `///         ${dev ? "DEVELOPMENT key (throwaway ceremony): never deploy on a public chain." : "Final key of circuits/private-perps/CEREMONY.md."} Do not edit; called through ${c.contract}Verifier.\n` +
        `contract ${g16} {`,
    );
  if (!verifier.includes(`contract ${g16} {`)) throw new Error("verifier rename failed");
  const adapter = `// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {${g16}} from "./${g16}.sol";

/// @title ${c.contract}Verifier
/// @notice Groth16 verifier of circuits/private-perps/${c.name}.circom, ${c.desc} (circuits/private-perps/README.md).
///         \`proof\` is a[0], a[1], b[0][0], b[0][1], b[1][0], b[1][1], c[0], c[1] exactly as snarkjs
///         \`groth16.exportSolidityCallData\` prints them. GENERATED by circuits/private-perps/ceremony.mjs.
contract ${c.contract}Verifier is ${g16} {
    /// @notice True for a key from a throwaway development ceremony. The deploy script refuses it on chain 4663.
    bool public constant DEVELOPMENT_KEY = ${dev ? "true" : "false"};

    function verify(uint256[8] calldata proof, uint256[${c.publics}] calldata pubSignals) external view returns (bool) {
        return this.verifyProof(
            [proof[0], proof[1]], [[proof[2], proof[3]], [proof[4], proof[5]]], [proof[6], proof[7]], pubSignals
        );
    }
}
`;
  return { verifier, adapter, g16 };
}

/** Exports keys and verifiers. Production writes src/private-perps, the keys and CEREMONY.md; dev writes src too. */
export async function finalize(dir, { dev = false } = {}) {
  const p = paths(dir);
  const t = load(p);
  checkTranscript(t, { dev });
  await verify(dir);
  const out = join(p.dir, "final");
  mkdirSync(out, { recursive: true });
  const sums = [];
  for (const c of CIRCUITS) {
    const zkey = p.zkey(c.name, lastIndex(t));
    copyFileSync(zkey, join(out, `${c.name}.zkey`));
    writeFileSync(join(out, `${c.name}.vkey.json`), JSON.stringify(await snarkjs.zKey.exportVerificationKey(zkey), null, 2) + "\n");
    execFileSync(snarkjsBin, ["zkey", "export", "solidityverifier", zkey, join(out, `${c.name}_verifier.sol`)], { cwd: contracts, stdio: "ignore", shell: WIN });
    const { verifier, adapter, g16 } = verifierSources(readFileSync(join(out, `${c.name}_verifier.sol`), "utf8"), c, { dev });
    writeFileSync(join(contracts, "src", "private-perps", `${g16}.sol`), verifier);
    writeFileSync(join(contracts, "src", "private-perps", `${c.contract}Verifier.sol`), adapter);
    mkdirSync(web, { recursive: true });
    copyFileSync(join(here, "build", `${c.name}_js`, `${c.name}.wasm`), join(web, `${c.name}.wasm`));
    copyFileSync(join(out, `${c.name}.vkey.json`), join(web, `${c.name}.vkey.json`));
    copyFileSync(join(out, `${c.name}.zkey`), join(web, `${c.name}.zkey`)); // git-ignored; served by the API in production
    for (const f of [`${c.name}.wasm`, `${c.name}.zkey`, `${c.name}.vkey.json`]) sums.push(`${await sha256(join(web, f))}  ${f}`);
  }
  writeFileSync(join(web, "SHA256SUMS"), sums.join("\n") + "\n");
  writeFileSync(join(web, "KEY"), dev ? "development\n" : "production\n");
  if (dev) return console.log(`dev finalize ok (DEVELOPMENT_KEY = true): ${out}`);
  writeFileSync(join(here, "ceremony-transcript.json"), JSON.stringify(t, null, 2) + "\n");
  console.log(`finalize ok\n${sums.join("\n")}`);
}

export async function dev(dir, contributors = 1) {
  await init(dir);
  for (let i = 1; i <= contributors; i++) await contribute(dir, `development contributor ${i}`);
  await beacon(dir, { hash: keccak256(toBytes("calyx-private-perps/development-beacon")), name: "development beacon" });
  await finalize(dir, { dev: true });
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const dir = arg("dir", DEFAULT_DIR);
  const run = {
    init: () => init(dir),
    contribute: () => contribute(dir, arg("name")),
    announce: () => announce(dir, Number(arg("blocks", 6000))),
    beacon: () => beacon(dir),
    verify: () => verify(dir),
    finalize: () => finalize(dir),
    dev: () => {
      if (!process.argv.includes("--dir")) throw new Error("dev needs an explicit --dir");
      return dev(dir, Number(arg("contributors", 1)));
    },
  }[process.argv[2]];
  if (!run) {
    console.error("usage: ceremony.mjs init | contribute --name <who> | announce | beacon | verify | finalize | dev --dir <d>");
    process.exit(2);
  }
  await run();
  await globalThis.curve_bn128?.terminate?.();
  process.exit(0);
}

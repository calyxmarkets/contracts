// Groth16 phase-2 ceremony for JoinSplit(32) (docs/shield-pool/02-formats.md s5, SPEC 2.1.0, owner decision D14).
// Phase 1 is the Perpetual Powers of Tau file ppot_0080_16.ptau. Phase 2 is ours: at least three contributions from
// fresh OS randomness in separate sessions, then a beacon over the hash of a Robinhood Chain (4663) block whose height
// was announced before the last contribution. The key is sound as long as one contributor destroyed their randomness.
//
// Every command works on one ceremony folder (--dir, default ~/.cache/zk/calyx-shield-pool-ceremony), which holds the
// r1cs, the numbered zkeys and transcript.json. Run from the contracts folder of any checkout of this branch:
//
//   node circuits/shield-pool/ceremony.mjs init                                 r1cs from build.mjs, ptau checked
//   node circuits/shield-pool/ceremony.mjs contribute --name "<who>"            one contribution; entropy = 64 OS bytes,
//                                                                              never printed, stored or logged
//   node circuits/shield-pool/ceremony.mjs announce [--blocks 6000]             fixes the beacon height: chain head + N
//   node circuits/shield-pool/ceremony.mjs beacon                               reads that block's hash, 10 iterations
//   node circuits/shield-pool/ceremony.mjs verify                               snarkjs zkey verify of the latest zkey
//   node circuits/shield-pool/ceremony.mjs finalize                             verifier, vkey, web files, CEREMONY.md
//   node circuits/shield-pool/ceremony.mjs dev --dir circuits/shield-pool/build/g16-dev   throwaway run for tests
//
// Order for the production run: init, contribute (circuits lane), contribute (contracts lane), announce, contribute
// (main session), beacon once the announced block exists, verify, finalize. `finalize` refuses a transcript that has
// fewer than three contributions, an announcement after the last contribution, or a beacon block older than the last
// contribution.
import { randomBytes, createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { closeSync, copyFileSync, createReadStream, existsSync, mkdirSync, openSync, readFileSync, unlinkSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import * as snarkjs from "snarkjs";
import { keccak256, toBytes } from "viem";

const here = dirname(fileURLToPath(import.meta.url));
const contracts = join(here, "..", "..");
const web = join(contracts, "circuits", "shield-pool", "keys");
// Windows ships the .cmd shim, which needs a shell
const WIN = process.platform === "win32";
const snarkjsBin = join(contracts, "node_modules", ".bin", WIN ? "snarkjs.cmd" : "snarkjs");
const ptau = process.env.PTAU ?? join(process.env.HOME, ".cache", "zk", "ppot_0080_16.ptau");
const PTAU_SHA256 = "ed3622a7c79b0b49aadd134ebbc5b77df8c8c59bccebdfd0d9bf2c1a51561cf9";
const RPC = process.env.RPC_4663 ?? "https://robinhood-rpc.publicnode.com";
const MIN_CONTRIBUTIONS = 3;
const BEACON_ITERATIONS = 10;

const arg = (name, fallback) => {
  const i = process.argv.indexOf(`--${name}`);
  return i > 0 ? process.argv[i + 1] : fallback;
};
const DEFAULT_DIR = join(process.env.HOME, ".cache", "zk", "calyx-shield-pool-ceremony");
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
    r1cs: join(d, "joinsplit.r1cs"),
    transcript: join(d, "transcript.json"),
    zkey: (n) => join(d, `joinsplit_${String(n).padStart(4, "0")}.zkey`),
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
  const r1cs = join(here, "build", "joinsplit.r1cs");
  if (!existsSync(r1cs)) throw new Error("no r1cs: run build.mjs first");
  if (existsSync(p.transcript)) throw new Error(`${p.dir} already holds a ceremony`);
  if ((await sha256(ptau)) !== PTAU_SHA256) throw new Error("ptau sha256 mismatch");
  mkdirSync(p.dir, { recursive: true });
  copyFileSync(r1cs, p.r1cs);
  await snarkjs.zKey.newZKey(p.r1cs, ptau, p.zkey(0));
  save(p, {
    circuit: "circuits/shield-pool/joinsplit.circom, JoinSplit(32)",
    r1csSha256: await sha256(p.r1cs),
    ptau: "ppot_0080_16.ptau",
    ptauSha256: PTAU_SHA256,
    steps: [{ step: "init", index: 0, at: now(), zkeySha256: await sha256(p.zkey(0)) }],
  });
  console.log(`init ok: ${p.zkey(0)}`);
}

export async function contribute(dir, name) {
  if (!name) throw new Error("--name required");
  const p = paths(dir);
  if (load(p).steps.some((s) => s.step === "beacon")) throw new Error("ceremony already closed by the beacon");
  // One contributor at a time: an exclusive lock file, released when this contribution is recorded.
  const lock = join(p.dir, "contribution.lock");
  closeSync(openSync(lock, "wx"));
  try {
    const t = load(p);
    const n = lastIndex(t);
    if (existsSync(p.zkey(n + 1))) throw new Error(`zkey ${n + 1} already exists`);
    if ((await sha256(p.zkey(n))) !== t.steps.find((s) => s.index === n).zkeySha256) throw new Error(`zkey ${n} changed since it was written`);
    // Fresh OS randomness, held only in this process. snarkjs hashes it into the contribution's secret.
    const hash = await snarkjs.zKey.contribute(p.zkey(n), p.zkey(n + 1), name, randomBytes(64).toString("hex"));
    t.steps.push({ step: "contribute", index: n + 1, name, at: now(), contributionHash: hex(hash), zkeySha256: await sha256(p.zkey(n + 1)) });
    save(p, t);
    console.log(`contribution ${n + 1} by ${name}\n  contribution hash ${hex(hash)}\n  next zkey ${p.zkey(n + 1)}`);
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
  const height = head + Number(blocks);
  t.steps.push({ step: "announce", at: now(), chainId, headAtAnnouncement: head, beaconHeight: height });
  save(p, t);
  console.log(`beacon height ${height} (head ${head} + ${blocks}, about ${Math.round((Number(blocks) * 0.101) / 60)} min at 101 ms blocks)`);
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
  const out = await snarkjs.zKey.beacon(p.zkey(n), p.zkey(n + 1), name ?? "beacon", hash.slice(2), BEACON_ITERATIONS);
  t.steps.push({ step: "beacon", index: n + 1, at: now(), beaconHash: hash, block, iterations: BEACON_ITERATIONS, contributionHash: hex(out), zkeySha256: await sha256(p.zkey(n + 1)) });
  save(p, t);
  console.log(`beacon ${n + 1} over ${hash}${block ? ` (block ${block.number})` : ""}: ${hex(out)}`);
}

export async function verify(dir) {
  const p = paths(dir);
  const t = load(p);
  const ok = await snarkjs.zKey.verifyFromR1cs(p.r1cs, ptau, p.zkey(lastIndex(t)));
  if (!ok) throw new Error("zkey does not verify against the r1cs and the ptau");
  console.log("zkey verify OK");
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

const ADAPTER = `// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {JoinSplitGroth16Verifier} from "./JoinSplitGroth16Verifier.sol";

/// @title JoinSplitVerifier
/// @notice Groth16 verifier of JoinSplit(32) behind the frozen ABI of docs/shield-pool/02-formats.md s5 (SPEC 2.1.0).
///         Words 0..7 of \`proof\` are a[0], a[1], b[0][0], b[0][1], b[1][0], b[1][1], c[0], c[1] exactly as snarkjs
///         \`groth16.exportSolidityCallData\` prints them; words 8..23 must be zero, else the proof is rejected.
///         The generated verifier reads its arguments straight from calldata, so the adapter reaches it through a
///         static self-call. No constructor arguments: the deploy script keeps \`new JoinSplitVerifier()\`.
contract JoinSplitVerifier is JoinSplitGroth16Verifier {
    function verifyProof(uint256[24] calldata proof, uint256[8] calldata pubSignals) external view returns (bool) {
        for (uint256 i = 8; i < 24; i++) {
            if (proof[i] != 0) return false;
        }
        return this.verifyProof(
            [proof[0], proof[1]], [[proof[2], proof[3]], [proof[4], proof[5]]], [proof[6], proof[7]], pubSignals
        );
    }
}
`;

function ceremonyMd(t, final) {
  const rows = t.steps
    .filter((s) => s.step === "contribute")
    .map((s) => `| ${s.index} | ${s.name} | ${s.at} | \`${s.contributionHash}\` |`)
    .join("\n");
  const a = t.steps.find((s) => s.step === "announce");
  const b = t.steps.at(-1);
  return `# Shield JoinSplit(32): Groth16 phase-2 ceremony

GENERATED by \`circuits/shield-pool/ceremony.mjs finalize\` from the transcript. SPEC 2.1.0, owner decision D14.

| Item | Value |
| :--- | :--- |
| Circuit | ${t.circuit} |
| r1cs sha256 | \`${t.r1csSha256}\` |
| Phase 1 | Perpetual Powers of Tau \`${t.ptau}\`, sha256 \`${t.ptauSha256}\` |
| Final zkey sha256 | \`${final.zkey}\` |
| Verification key sha256 | \`${final.vkey}\` |

## Contributions

Each contribution was made from 64 bytes of fresh OS randomness in its own session; the randomness was never printed or
stored. The contribution hash is what snarkjs prints for that contribution and what \`snarkjs zkey verify\` lists.

| # | Contributor | Time (UTC) | Contribution hash |
| :--- | :--- | :--- | :--- |
${rows}

## Beacon

| Item | Value |
| :--- | :--- |
| Announced | ${a.at}, chain ${a.chainId} head ${a.headAtAnnouncement}, before contribution ${t.steps.filter((s) => s.step === "contribute").at(-1).index} |
| Beacon block | ${b.block.number}, time ${new Date(b.block.timestamp * 1000).toISOString()} |
| Beacon value (block hash) | \`${b.beaconHash}\` |
| Iterations | 2^${b.iterations} |
| Beacon contribution hash | \`${b.contributionHash}\` |

## Check it yourself

From the \`contracts\` folder, with the final zkey downloaded from the URL in \`/v1/shield-pool/meta\` (\`zk.zkey\`):

\`\`\`bash
sha256sum joinsplit.zkey                     # must equal the final zkey sha256 above
node circuits/shield-pool/build.mjs            # rebuilds circuits/shield-pool/build/joinsplit.r1cs
npx snarkjs zkey verify circuits/shield-pool/build/joinsplit.r1cs ~/.cache/zk/ppot_0080_16.ptau joinsplit.zkey
\`\`\`

\`zkey verify\` prints every contribution hash above and the beacon; it must end with \`ZKey Ok!\`.
\`npx snarkjs zkey export solidityverifier joinsplit.zkey out.sol\` gives \`src/shield-pool/JoinSplitGroth16Verifier.sol\`
apart from the pragma, the contract name and the header comment.
`;
}

/**
 * Exports the verifier and vkey of the latest (beacon) zkey. Production: writes src/shield-pool/JoinSplitGroth16Verifier.sol,
 * src/shield-pool/JoinSplitVerifier.sol, the web files, SHA256SUMS and CEREMONY.md. Dev: writes only inside the folder.
 */
export async function finalize(dir, { dev = false } = {}) {
  const p = paths(dir);
  const t = load(p);
  checkTranscript(t, { dev });
  await verify(dir);
  const zkey = p.zkey(lastIndex(t));
  const out = join(p.dir, "final");
  mkdirSync(out, { recursive: true });
  copyFileSync(zkey, join(out, "joinsplit.zkey"));
  writeFileSync(join(out, "joinsplit.vkey.json"), JSON.stringify(await snarkjs.zKey.exportVerificationKey(zkey), null, 2) + "\n");
  execFileSync(snarkjsBin, ["zkey", "export", "solidityverifier", zkey, join(out, "Groth16Verifier.sol")], { cwd: contracts, stdio: "ignore", shell: WIN });
  const generated = readFileSync(join(out, "Groth16Verifier.sol"), "utf8");
  const verifier = generated
    .replace(/pragma solidity [^;]+;/, "pragma solidity 0.8.26;")
    .replace(
      /contract Groth16Verifier \{/,
      "/// @notice GENERATED by snarkjs 0.7.5 (`zkey export solidityverifier`) from circuits/shield-pool/joinsplit.circom and the\n" +
        "///         final zkey of circuits/shield-pool/CEREMONY.md. Do not edit. Called through JoinSplitVerifier.\n" +
        "contract JoinSplitGroth16Verifier {",
    );
  if (verifier === generated || !verifier.includes("contract JoinSplitGroth16Verifier {")) throw new Error("verifier rename failed");
  writeFileSync(join(out, "JoinSplitGroth16Verifier.sol"), verifier);
  writeFileSync(join(out, "JoinSplitVerifier.sol"), ADAPTER);
  const final = { zkey: await sha256(join(out, "joinsplit.zkey")), vkey: await sha256(join(out, "joinsplit.vkey.json")) };
  if (dev) return console.log(`dev finalize ok: ${out}`);

  copyFileSync(join(out, "JoinSplitGroth16Verifier.sol"), join(contracts, "src", "shield-pool", "JoinSplitGroth16Verifier.sol"));
  copyFileSync(join(out, "JoinSplitVerifier.sol"), join(contracts, "src", "shield-pool", "JoinSplitVerifier.sol"));
  mkdirSync(web, { recursive: true });
  copyFileSync(join(here, "build", "joinsplit_js", "joinsplit.wasm"), join(web, "joinsplit.wasm"));
  copyFileSync(join(out, "joinsplit.vkey.json"), join(web, "joinsplit.vkey.json"));
  copyFileSync(join(out, "joinsplit.zkey"), join(web, "joinsplit.zkey")); // git-ignored; served from server 1 (D17)
  const sums = [];
  for (const f of ["joinsplit.wasm", "joinsplit.zkey", "joinsplit.vkey.json"]) sums.push(`${await sha256(join(web, f))}  ${f}`);
  writeFileSync(join(web, "SHA256SUMS"), sums.join("\n") + "\n");
  writeFileSync(join(here, "CEREMONY.md"), ceremonyMd(t, final));
  writeFileSync(join(here, "ceremony-transcript.json"), JSON.stringify(t, null, 2) + "\n");
  console.log(`finalize ok\n${sums.join("\n")}`);
}

/** Throwaway ceremony for development and tests: N contributors, a fixed public beacon, outputs inside the folder. */
export async function dev(dir, contributors = 2) {
  await init(dir);
  for (let i = 1; i <= contributors; i++) await contribute(dir, `development contributor ${i}`);
  await beacon(dir, { hash: keccak256(toBytes("calyx-shield-pool/development-beacon")), name: "development beacon" });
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
      return dev(dir, Number(arg("contributors", 2)));
    },
  }[process.argv[2]];
  if (!run) {
    console.error("usage: ceremony.mjs init | contribute --name <who> | announce | beacon | verify | finalize | dev --dir <d> [--dir <d>]");
    process.exit(2);
  }
  await run();
  await globalThis.curve_bn128?.terminate?.();
  process.exit(0);
}

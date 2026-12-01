// Compiles the Private Perps circuits. Run from the contracts folder, with circom 2.2.x on the PATH and `pnpm install`
// done:
//   node circuits/private-perps/build.mjs          r1cs, sym, wasm in circuits/private-perps/build/ (git-ignored)
//   node circuits/private-perps/build.mjs --dev    also a throwaway ceremony in build/g16-dev, whose verifiers go to
//                                                  src/private-perps with DEVELOPMENT_KEY = true (tests, local runs)
// The production keys come from ceremony.mjs (init, contribute x3, announce, beacon, finalize).
// --O2 keeps PerpBatch(8) under 2^16 constraints, the size of the Perpetual Powers of Tau file.
import { execFileSync } from "node:child_process";
import { mkdirSync, rmSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { sha256, PTAU_SHA256, ptau } from "./ceremony.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const contracts = join(here, "..", "..");
const build = join(here, "build");
const WIN = process.platform === "win32";
const run = (cmd, args) => execFileSync(cmd, args, { cwd: contracts, stdio: "inherit", shell: WIN });

mkdirSync(build, { recursive: true });
for (const c of ["perp_batch", "perp_close"]) {
  run("circom", [`circuits/private-perps/${c}.circom`, "--O2", "--r1cs", "--wasm", "--sym", "-o", "circuits/private-perps/build"]);
  console.log(c, "r1cs", await sha256(join(build, `${c}.r1cs`)));
  console.log(c, "wasm", await sha256(join(build, `${c}_js`, `${c}.wasm`)));
}

if (process.argv.includes("--dev")) {
  if ((await sha256(ptau)) !== PTAU_SHA256) throw new Error(`ptau sha256 mismatch (${ptau})`);
  const dir = join(build, "g16-dev");
  rmSync(dir, { recursive: true, force: true });
  const { dev } = await import("./ceremony.mjs");
  await dev(dir, 1);
  await globalThis.curve_bn128?.terminate?.();
}
process.exit(0);

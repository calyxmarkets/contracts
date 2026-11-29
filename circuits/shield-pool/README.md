# Shield circuit: JoinSplit(32)

`joinsplit.circom` is the only Shield circuit (docs/shield-pool/02-formats.md section 5, `SPEC_VERSION 2.1.0`). One
proof serves Transfer, Withdraw and Order: two input notes, two output notes, one asset, and a public value leaving the
notes. Public signals, in this order: `root, nullifier[0], nullifier[1], commitmentOut[0], commitmentOut[1],
publicAsset, publicAmount, extHash`.

Proof system: **Groth16 on BN254** (owner decision D14), phase 1 `ppot_0080_16.ptau`, phase 2 our own ceremony closed by
a public beacon (`CEREMONY.md` once finalized). PLONK (SPEC 2.0.0) stays in `build.mjs --plonk` as a fallback only.

| Measure | Value |
| :--- | :--- |
| R1CS (circom 2.2.2, default `--O1`) | 18,761 non-linear + 20,675 linear = 39,436 constraints, 39,507 wires |
| Witness (Node, wasm) | 0.11 s |
| Groth16 proof, Node 24, i5-12500H 16 threads | 2.3 to 3.0 s |
| Groth16 zkey | about 18.5 MB, served from server 1 (D17), sha256 in `SHA256SUMS` and `/v1/shield-pool/meta` |
| `joinsplit.wasm` | 2,614,838 bytes |
| PLONK fallback | 46,486 PLONK constraints, zkey 173 MB, proof 34 to 43 s (Node and Chromium) |

## Files

| File | Job |
| :--- | :--- |
| `joinsplit.circom` | The circuit |
| `lib.mjs` | Node reference of 02-formats.md: Poseidon(1..3) from circomlib's constants, keys, BabyJubJub, address, tree, encryption, extHash, witness input, `groth16Words` |
| `build.mjs` | circom (r1cs, wasm); `--dev` throwaway Groth16 ceremony; `--plonk` fallback |
| `ceremony.mjs` | Groth16 phase 2: init, contribute, announce, beacon, verify, finalize |
| `joinsplit.test.mjs` | Valid and adversarial witnesses, real proofs, public-signal binding |
| `fixtures.mjs` | `test/fixtures/shield-pool.json` (02-formats.md s8) |
| `bench.mjs`, `bench.html` | Proving time in Node and in a browser |

`finalize` writes `src/shield-pool/JoinSplitGroth16Verifier.sol` (snarkjs `Groth16Verifier`, pragma 0.8.26, renamed) and
`src/shield-pool/JoinSplitVerifier.sol`, the adapter that keeps the frozen ABI `verifyProof(uint256[24], uint256[8])`:
words 0..7 are a, b, c as `groth16.exportSolidityCallData` prints them (`lib.mjs` `groth16Words`), words 8..23 must be
zero or it returns false. It inherits the generated verifier and calls it through a static self-call (the generated code
reads its arguments from calldata), so it has no constructor arguments.

## Rebuild and check

From the `contracts` folder, with circom 2.2.x on the PATH (`cargo install --locked --git
https://github.com/iden3/circom --tag v2.2.2 circom`) and `npm ci` done:

```bash
curl -fLo ~/.cache/zk/ppot_0080_16.ptau https://pse-trusted-setup-ppot.s3.eu-central-1.amazonaws.com/pot28_0080/ppot_0080_16.ptau
heavy node circuits/shield-pool/build.mjs
heavy node --test circuits/shield-pool/joinsplit.test.mjs
heavy node circuits/shield-pool/fixtures.mjs
```

The tests and fixtures use the final key in `circuits/shield-pool/keys/` (the zkey there is git-ignored: download it
from server 1 and check `SHA256SUMS`), or any key folder given in `G16_DIR` (for example
`circuits/shield-pool/build/g16-dev/final` after `build.mjs --dev`). The ptau must have sha256
`ed3622a7c79b0b49aadd134ebbc5b77df8c8c59bccebdfd0d9bf2c1a51561cf9`.

## Ceremony

Folder `~/.cache/zk/calyx-shield-pool-ceremony` (any `--dir` works). Each contributor runs, in their own session:

```bash
node circuits/shield-pool/ceremony.mjs contribute --name "<who>"
```

The command takes 64 bytes of OS randomness, never prints or stores them, writes the next zkey and appends the
contribution hash to `transcript.json`. Before the last contribution, `announce` fixes the beacon height (chain head +
6,000 blocks, about 10 minutes). After the last contribution and once that block exists, `beacon` reads its hash from
Robinhood Chain and closes the ceremony (10 iterations). `finalize` runs `zkey verify`; it refuses a transcript with
fewer than three contributions, a late announcement or an early beacon block. It publishes `CEREMONY.md`,
`ceremony-transcript.json`, the verifier, the vkey and `SHA256SUMS`.

## What the tests prove

Every intermediate signal is fixed by `<==` from the inputs; the only `<--` hints are circomlib's `Num2Bits` bits and
`IsZero` inverse, both fully constrained. So a witness the calculator refuses is a witness no prover can build. Valid
witnesses are also checked against the r1cs (`wtns check`), and transfer, withdraw and order are proven and verified,
with each of the 8 public signals tampered in turn.

Accepted: transfer with hidden asset, transfer with a fee, withdraw (real + dummy), order (dummy + real WETH),
publicAmount 0 with any publicAsset, two dummies, amounts at 2^96 - 1, an older root, another owner's own note.

Refused: outputs above inputs; publicAmount above the difference; a negative output or publicAmount through field wrap
(F - 1); a dummy with amount > 0 off the tree; amounts of 2^96 (output, public, and an input leaf); a USDG note spent
as WETH; USDG and WETH notes in one proof; an output commitment of another asset; publicAsset different from or hidden
for a non-zero publicAmount; a root the note is not under; another owner's keys; a viewing key (nk without ask); ask
with another nk; any other nullifier value, or one built with another nk or leaf index; a second nullifier for the
same note through another leaf index; a non-boolean path bit; an output commitment that does not match its opening.

The same note in both input slots gives two equal nullifiers; the circuit allows it and the pool refuses it (N-2).

## Fixtures

`test/fixtures/shield-pool.json` holds the fixed test environment (chain 31337, pool
`0x00000000000000000000000000000000005e1d02`, mock USDG `0x…5d06`, mock WETH `0x…57e70`), a seed and its keys, a
recipient's keys, Poseidon vectors, two deposits, and a transfer, a withdraw and an order with their 24-word proofs,
public signals, `SpendProof` fields, arguments, ciphertexts and `extHash`, plus the sha256 of the zkey that made them.
The three proofs replay in order on a fresh pool (see the header of `fixtures.mjs`). Keys, notes, ciphertexts, roots
and `extHash` are deterministic; proof words change on every run.

Ciphertext key: `ikm` is `S.x` as 32 big-endian bytes (02-formats.md: integers are big-endian unless stated).

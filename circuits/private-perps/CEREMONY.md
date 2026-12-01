# Private Perps: Groth16 phase-2 ceremony

One ceremony for both circuits, `PerpBatch(8)` and `PerpClose(32)`, run with
[`ceremony.mjs`](ceremony.mjs). Every contributor contributed to both keys in the same step. Each key is sound as long as
one contributor destroyed their randomness.

| Item | Value |
| :--- | :--- |
| Circuits | `perp_batch.circom` PerpBatch(8), `perp_close.circom` PerpClose(32), compiled with circom 2.2.2 `--O2` |
| r1cs sha256 | perp_batch `c89ce0d8621da21c5ac49d973fa266efe26a6aab1f3992db53628f56a4fc4fc3` |
| | perp_close `aad83a8917997ffd506d7fd4a1ad3f05996e73c7a24db3d47a25d28a6ab1c7fe` |
| Phase 1 | Perpetual Powers of Tau `ppot_0080_16.ptau`, sha256 `ed3622a7c79b0b49aadd134ebbc5b77df8c8c59bccebdfd0d9bf2c1a51561cf9` |
| Final keys | [`keys/SHA256SUMS`](keys/SHA256SUMS) |

## Contributions

Each contribution was made from 64 bytes of fresh OS randomness in its own process; the randomness was never printed or
stored. The hashes are what snarkjs prints for each contribution and what `snarkjs zkey verify` lists.

| # | Contributor | Time (UTC) | perp_batch contribution hash | perp_close contribution hash |
| :--- | :--- | :--- | :--- | :--- |
| 1 | Calyx circuits lane | 2026-12-01 15:20:20 | `0x4af1df16703e49adff261f9ec612d1e75f376ef512ee662e1b1f328607eef817b0f294d671d9a131d85181e5b28c603e13b7ad8e73d749fc896673d5035f2edd` | `0xb64af1140c78d3765da77a839e6e89c4da55ff2804ff434eb387bb05c82967e487da90793543edd932eb1ad51816f1e5e32f84d297d4e9f31117429516f07bf4` |
| 2 | Calyx contracts lane | 2026-12-01 15:20:33 | `0x643750a5e127765c1d8f0a628020664d38decc0481a361d2c370630a0213ba0eb0938d019dc7be8dfac75a5badec37443d574c65097cf2cf28de25970ce7d3c1` | `0x50f896525267fdb5ebb406b6af8a1e42a025210a5a09bddab998075e9fd919b95a12cb3263b66b01e3200c1cd45bd83dbf0eca7b79f80801a4fabbee015ed4c3` |
| 3 | Calyx main session | 2026-12-01 15:27:06 | `0x45d5cbc0ac6fc08917349df40fb1896391bf5b2d48059dfee37e812f0c4c4344304892e933edc83bd5a0241e75e6e7ab74d20a86203864c2340bde2c4438f56f` | `0x96c0a705bad843250fa72a355f16de686fb0e091b61e66a09e83f5479043c838369ee03e67491773bdcf67cbc2a636147a37d193212bb1d2ee6c6607679d15c4` |

The same values, with the zkey hash after each step, are in [`ceremony-transcript.json`](ceremony-transcript.json).

## Beacon

| Item | Value |
| :--- | :--- |
| Announced | 2026-12-01 15:20:37 UTC, chain 4663 head 127438322, before contribution 3 |
| Beacon block | 127444322 (time 2026-12-01 15:30:41 UTC on chain) |
| Beacon value (block hash) | `0xa88a2e92d7cf64070d10499d9a0c8ff36d8df668b6f4b6e0f3ea9a60a6153e58` |
| Iterations | 2^10 |
| Beacon contribution hash, perp_batch | `0xaa09f9c6e9cf1f1a70ff44179ab0a37a9fb8a786c2ff687c4f066fb7b884694883a61a7edfd5e148322030a8fcc2a5be646fb28895455c189357c75633ce0cb6` |
| Beacon contribution hash, perp_close | `0x2a5b143743f6108fe1bf932f4d5afebee9587d41e217a26773611c5bcf93b479c0c4f31c23e1ccb5c654489f7241821f9ebe6502d34448a8934b91392f632fe6` |

## Check it yourself

From this repository, with circom 2.2.x and the Perpetual Powers of Tau file:

```bash
npm ci
node circuits/private-perps/build.mjs        # rebuilds circuits/private-perps/build/*.r1cs
sha256sum circuits/private-perps/keys/*.zkey  # must match keys/SHA256SUMS
npx snarkjs zkey verify circuits/private-perps/build/perp_batch.r1cs ~/.cache/zk/ppot_0080_16.ptau circuits/private-perps/keys/perp_batch.zkey
npx snarkjs zkey verify circuits/private-perps/build/perp_close.r1cs ~/.cache/zk/ppot_0080_16.ptau circuits/private-perps/keys/perp_close.zkey
```

Each `zkey verify` prints the three contributions above and the beacon, and must end with `ZKey Ok!`.
`npx snarkjs zkey export solidityverifier keys/perp_batch.zkey out.sol` gives `src/private-perps/PerpBatchGroth16Verifier.sol`
apart from the pragma, the contract name and the header comment; the same holds for the close key.

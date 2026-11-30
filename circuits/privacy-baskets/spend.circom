pragma circom 2.1.9;

// Calyx Privacy Baskets Spend circuit (docs/privacy-baskets/02-formats.md section 5, SPEC_VERSION 1.0.0).
//
// One circuit for Order (buy or sell), Withdraw and Merge. Two input notes, two output notes.
//   note 0 (input 0, output 0) carries `publicAsset` (USDG, or the units of one basket);
//   note 1 (input 1, output 1) carries USDG and pays the relayer `fee`, or, when the private flag `sameAsset` is 1, it
//   carries `publicAsset` too, so two unit notes can be joined (a units-only spend then carries no fee).
// When publicAsset == USDG both legs are USDG and their values are pooled. It proves, without saying which notes:
//   1. both inputs belong to the prover: npk = Poseidon(mpk, blinding), mpk = Poseidon(Poseidon(ask), nk);
//   2. every input with amount > 0 is a leaf under `root` (an amount-0 input is a dummy and skips the tree);
//   3. nullifier[i] = Poseidon(nk, commitment_i, leafIndex_i);
//   4. commitmentOut[j] = Poseidon(outNpk[j], asset_j, outAmount[j]);
//   5. every amount, publicAmount and fee is in [0, 2^96);
//   6. value conservation per leg (pooled when the main asset is USDG).
// `extHash` binds the proof to the operation's arguments; the vault recomputes it.

include "../../node_modules/circomlib/circuits/poseidon.circom";
include "../../node_modules/circomlib/circuits/bitify.circom";
include "../../node_modules/circomlib/circuits/comparators.circom";

template DualMux() {
    signal input in[2];
    signal input s;
    signal output out[2];

    s * (1 - s) === 0;
    out[0] <== (in[1] - in[0]) * s + in[0];
    out[1] <== (in[0] - in[1]) * s + in[1];
}

template MerkleRoot(levels) {
    signal input leaf;
    signal input pathElements[levels];
    signal input pathIndices[levels];
    signal output root;

    component mux[levels];
    component hash[levels];
    for (var i = 0; i < levels; i++) {
        mux[i] = DualMux();
        mux[i].in[0] <== i == 0 ? leaf : hash[i - 1].out;
        mux[i].in[1] <== pathElements[i];
        mux[i].s <== pathIndices[i];
        hash[i] = Poseidon(2);
        hash[i].inputs[0] <== mux[i].out[0];
        hash[i].inputs[1] <== mux[i].out[1];
    }
    root <== hash[levels - 1].out;
}

template Spend(levels, usdgId) {
    // Public, in this exact order (pubSignals 0..8).
    signal input root;
    signal input nullifier[2];
    signal input commitmentOut[2];
    signal input publicAsset;
    signal input publicAmount;
    signal input fee;
    signal input extHash;

    // Private.
    signal input ask;
    signal input nk;
    signal input inAmount[2];
    signal input inBlinding[2];
    signal input inPathElements[2][levels];
    signal input inPathIndices[2][levels];
    signal input outNpk[2];
    signal input outAmount[2];
    signal input sameAsset;

    var assetOf[2];
    assetOf[0] = publicAsset;
    sameAsset * (1 - sameAsset) === 0;
    signal asset1;
    asset1 <== usdgId + sameAsset * (publicAsset - usdgId);
    assetOf[1] = asset1;

    component akHash = Poseidon(1);
    akHash.inputs[0] <== ask;
    component mpkHash = Poseidon(2);
    mpkHash.inputs[0] <== akHash.out;
    mpkHash.inputs[1] <== nk;

    component inRange[2];
    component npkHash[2];
    component inCommit[2];
    component tree[2];
    component nullHash[2];
    component rootCheck[2];
    signal leafIndexAcc[2][levels + 1];

    for (var i = 0; i < 2; i++) {
        inRange[i] = Num2Bits(96);
        inRange[i].in <== inAmount[i];

        npkHash[i] = Poseidon(2);
        npkHash[i].inputs[0] <== mpkHash.out;
        npkHash[i].inputs[1] <== inBlinding[i];

        inCommit[i] = Poseidon(3);
        inCommit[i].inputs[0] <== npkHash[i].out;
        inCommit[i].inputs[1] <== assetOf[i];
        inCommit[i].inputs[2] <== inAmount[i];

        tree[i] = MerkleRoot(levels);
        tree[i].leaf <== inCommit[i].out;
        leafIndexAcc[i][0] <== 0;
        for (var j = 0; j < levels; j++) {
            tree[i].pathElements[j] <== inPathElements[i][j];
            tree[i].pathIndices[j] <== inPathIndices[i][j];
            leafIndexAcc[i][j + 1] <== leafIndexAcc[i][j] + inPathIndices[i][j] * (1 << j);
        }

        nullHash[i] = Poseidon(3);
        nullHash[i].inputs[0] <== nk;
        nullHash[i].inputs[1] <== inCommit[i].out;
        nullHash[i].inputs[2] <== leafIndexAcc[i][levels];
        nullifier[i] === nullHash[i].out;

        rootCheck[i] = ForceEqualIfEnabled();
        rootCheck[i].enabled <== inAmount[i];
        rootCheck[i].in[0] <== root;
        rootCheck[i].in[1] <== tree[i].root;
    }

    component outRange[2];
    component outCommit[2];
    for (var j = 0; j < 2; j++) {
        outRange[j] = Num2Bits(96);
        outRange[j].in <== outAmount[j];
        outCommit[j] = Poseidon(3);
        outCommit[j].inputs[0] <== outNpk[j];
        outCommit[j].inputs[1] <== assetOf[j];
        outCommit[j].inputs[2] <== outAmount[j];
        commitmentOut[j] === outCommit[j].out;
    }

    component amountRange = Num2Bits(96);
    amountRange.in <== publicAmount;
    component feeRange = Num2Bits(96);
    feeRange.in <== fee;

    component isU = IsEqual();
    isU.in[0] <== publicAsset;
    isU.in[1] <== usdgId;

    // Every term is below 2^96, so no difference wraps the field in a way two sides could exploit:
    // |d0|, |d1| < 2^98 and the constraints below force d1 == 0 (other asset) or d0 + d1 == 0 (USDG).
    signal d0;
    signal d1;
    d0 <== inAmount[0] - outAmount[0] - publicAmount;
    d1 <== inAmount[1] - outAmount[1] - fee;
    // Pooled when both legs hold the same asset: USDG main leg, or sameAsset. A pooled units spend cannot pay a fee
    // (the fee is always USDG), so sameAsset with a non-USDG asset forces fee == 0.
    signal pool;
    pool <== isU.out + sameAsset - isU.out * sameAsset;
    signal unitsOnly;
    unitsOnly <== sameAsset * (1 - isU.out);
    unitsOnly * fee === 0;
    signal pooled;
    pooled <== pool * d1;
    d0 + pooled === 0;
    d1 - pooled === 0;

    signal extSquare;
    extSquare <== extHash * extHash;
}

// usdgId = uint160(USDG on Robinhood Chain 4663, 0x5fc5360D0400a0Fd4f2af552ADD042D716F1d168).
component main {public [root, nullifier, commitmentOut, publicAsset, publicAmount, fee, extHash]} =
    Spend(20, 546752078524806549824452760637979359403954000232);

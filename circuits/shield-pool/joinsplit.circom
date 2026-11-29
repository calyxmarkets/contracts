pragma circom 2.1.9;

// Calyx Shield JoinSplit circuit (docs/shield-pool/02-formats.md section 5, SPEC_VERSION 2.0.0).
//
// One circuit for Transfer, Withdraw and Order: two input notes, two output notes, one asset per transaction and a
// public value leaving the notes (`publicAmount`). It proves, without saying which notes are spent:
//   1. both inputs belong to the prover's keys: npk = Poseidon(mpk, blinding), mpk = Poseidon(Poseidon(ask), nk);
//   2. every input with amount > 0 is a leaf of the pool's tree under `root` (an amount-0 input is a dummy and skips
//      the tree check; its random blinding keeps its nullifier unique);
//   3. nullifier[i] = Poseidon(nk, commitment_i, leafIndex_i), leafIndex_i read from the Merkle path bits;
//   4. commitmentOut[j] = Poseidon(outNpk[j], asset, outAmount[j]);
//   5. every amount, and publicAmount, is in [0, 2^96), so no sum below can wrap the field;
//   6. in0 + in1 == out0 + out1 + publicAmount (value conservation, one asset for all four notes);
//   7. publicAmount > 0 implies publicAsset == asset.
// `extHash` binds the proof to the operation's arguments (02-formats.md section 6); the pool recomputes it.

include "../../node_modules/circomlib/circuits/poseidon.circom";
include "../../node_modules/circomlib/circuits/bitify.circom";
include "../../node_modules/circomlib/circuits/comparators.circom";

// Swaps (left, right) when s == 1 and forces s to be a bit.
template DualMux() {
    signal input in[2];
    signal input s;
    signal output out[2];

    s * (1 - s) === 0;
    out[0] <== (in[1] - in[0]) * s + in[0];
    out[1] <== (in[0] - in[1]) * s + in[1];
}

// Root of the binary Poseidon(2) tree above `leaf`. Bit i == 1 means the running node is the right child at level i.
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

template JoinSplit(levels) {
    // Public, in this exact order (pubSignals indices 0..7).
    signal input root;
    signal input nullifier[2];
    signal input commitmentOut[2];
    signal input publicAsset;
    signal input publicAmount;
    signal input extHash;

    // Private.
    signal input ask;
    signal input nk;
    signal input asset;
    signal input inAmount[2];
    signal input inBlinding[2];
    signal input inPathElements[2][levels];
    signal input inPathIndices[2][levels];
    signal input outNpk[2];
    signal input outAmount[2];

    // Keys: one ask and one nk for both inputs.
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
        inCommit[i].inputs[1] <== asset;
        inCommit[i].inputs[2] <== inAmount[i];

        // The Merkle path also forces every path bit to be boolean (DualMux).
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

        // A dummy input (amount 0) skips the tree; any input with value must be under the public root.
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
        outCommit[j].inputs[1] <== asset;
        outCommit[j].inputs[2] <== outAmount[j];
        commitmentOut[j] === outCommit[j].out;
    }

    component publicRange = Num2Bits(96);
    publicRange.in <== publicAmount;

    // Every term is below 2^96, so neither side can reach the field modulus.
    inAmount[0] + inAmount[1] === outAmount[0] + outAmount[1] + publicAmount;

    // Value leaving the notes is paid in the notes' asset.
    publicAmount * (asset - publicAsset) === 0;

    // A public input that no constraint uses could be changed without breaking the proof; squaring it binds it.
    signal extSquare;
    extSquare <== extHash * extHash;
}

component main {public [root, nullifier, commitmentOut, publicAsset, publicAmount, extHash]} = JoinSplit(32);

pragma circom 2.1.9;

// Calyx Private Perps close request circuit (circuits/private-perps/README.md, SPEC 1.0.0).
//
// The owner of a position proves, without saying which position:
//   1. it owns the position leaf: npk = Poseidon(mpk, blinding), mpk = Poseidon(Poseidon(ask), nk) (the Shield keys);
//   2. the leaf Poseidon(npk, PERP_TAG, posHash) is in the tree under `root`;
//   3. tag = Poseidon(TAG_DOMAIN, salt, leafIndex), leafIndex read from the path bits. The contract spends the tag, so
//      the position can be closed or liquidated once, whichever comes first;
//   4. closeCommit = Poseidon(CLOSE_DOMAIN, posHash, npkOut, closeSalt, tp, sl) for the same posHash, so the batch
//      circuit can only pay this position's own value, to the cash note key the owner chose;
//   5. the position belongs to the public `market`.
// `extHash` binds the proof to the call's arguments (relayer, payload); the contract recomputes it.

include "./common.circom";

template PerpClose(levels) {
    // Public, in this exact order (pubSignals 0..4).
    signal input root;
    signal input tag;
    signal input closeCommit;
    signal input market;
    signal input extHash;

    // Private.
    signal input ask;
    signal input nk;
    signal input blinding;
    signal input side;
    signal input size;
    signal input entry;
    signal input coll;
    signal input fund;
    signal input salt;
    signal input ptp; // the position own take-profit / stop-loss
    signal input psl;
    signal input pathElements[levels];
    signal input pathIndices[levels];
    signal input npkOut;
    signal input closeSalt;
    signal input tp;
    signal input sl;

    component ak = Poseidon(1);
    ak.inputs[0] <== ask;
    component mpk = Poseidon(2);
    mpk.inputs[0] <== ak.out;
    mpk.inputs[1] <== nk;
    component npk = Poseidon(2);
    npk.inputs[0] <== mpk.out;
    npk.inputs[1] <== blinding;

    component posHash = PositionHash();
    posHash.market <== market;
    posHash.side <== side;
    posHash.size <== size;
    posHash.entry <== entry;
    posHash.collateral <== coll;
    posHash.funding <== fund;
    posHash.salt <== salt;
    posHash.tp <== ptp;
    posHash.sl <== psl;

    component leaf = Poseidon(3);
    leaf.inputs[0] <== npk.out;
    leaf.inputs[1] <== PERP_TAG();
    leaf.inputs[2] <== posHash.out;

    component tree = MerkleRootIndex(levels);
    tree.leaf <== leaf.out;
    for (var i = 0; i < levels; i++) {
        tree.pathElements[i] <== pathElements[i];
        tree.pathIndices[i] <== pathIndices[i];
    }
    root === tree.root;

    component tagHash = Poseidon(3);
    tagHash.inputs[0] <== TAG_DOMAIN();
    tagHash.inputs[1] <== salt;
    tagHash.inputs[2] <== tree.index;
    tag === tagHash.out;

    // Trigger prices must fit the batch circuit's 64-bit comparisons, or the request could never settle.
    component rTp = Num2Bits(64);
    rTp.in <== tp;
    component rSl = Num2Bits(64);
    rSl.in <== sl;

    component cc = Poseidon(6);
    cc.inputs[0] <== CLOSE_DOMAIN();
    cc.inputs[1] <== posHash.out;
    cc.inputs[2] <== npkOut;
    cc.inputs[3] <== closeSalt;
    cc.inputs[4] <== tp;
    cc.inputs[5] <== sl;
    closeCommit === cc.out;

    signal extSquare;
    extSquare <== extHash * extHash;
}

component main {public [root, tag, closeCommit, market, extHash]} = PerpClose(32);

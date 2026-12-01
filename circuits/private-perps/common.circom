pragma circom 2.1.9;

// Shared pieces of the Private Perps circuits (circuits/private-perps/README.md).

include "../../node_modules/circomlib/circuits/poseidon.circom";
include "../../node_modules/circomlib/circuits/bitify.circom";
include "../../node_modules/circomlib/circuits/comparators.circom";

// Domain constants: keccak256("calyx-private-perps/<name>") mod p. circuits/private-perps/lib.mjs derives the same values
// and the circuit tests check them, so a typo here fails the tests.
function PERP_TAG() { return 19965393662907156130118236231122309998951045483442299430178432372638406584003; }
function ORDER_DOMAIN() { return 2338900900694001855784176095873241231193559732364898437992816488500223931706; }
function CLOSE_DOMAIN() { return 8172569976146401006972331975443618669526976279838369495884706516273259806175; }
function TAG_DOMAIN() { return 19491728255415865657657615779449956326599744803215160726455874981244425051935; }

// q = floor(num / den), with den > 0 forced (r < den has no solution for den == 0).
// num < 2^(qBits + denBits) must hold for the caller's inputs so q * den + r cannot wrap the field.
template DivFloor(qBits, denBits) {
    signal input num;
    signal input den;
    signal output q;
    signal r;

    q <-- num \ den;
    r <-- num % den;
    num === q * den + r;

    component qRange = Num2Bits(qBits);
    qRange.in <== q;
    component rRange = Num2Bits(denBits);
    rRange.in <== r;
    component lt = LessThan(denBits);
    lt.in[0] <== r;
    lt.in[1] <== den;
    lt.out === 1;
}

// Sign and magnitude of x, for |x| < 2^bits (x read as a signed value: p - k means -k).
// nonneg = 1 when x >= 0. abs = |x|.
template SignedAbs(bits) {
    signal input x;
    signal output nonneg;
    signal output abs;

    component b = Num2Bits(bits + 1);
    b.in <== x + (1 << bits);
    nonneg <== b.out[bits];
    abs <== (2 * nonneg - 1) * x;
}

// out = 1 if in != 0.
template NonZero() {
    signal input in;
    signal output out;
    component z = IsZero();
    z.in <== in;
    out <== 1 - z.out;
}

// Swaps (left, right) when s == 1 and forces s to be a bit. Same as the Shield JoinSplit circuit.
template DualMux() {
    signal input in[2];
    signal input s;
    signal output out[2];

    s * (1 - s) === 0;
    out[0] <== (in[1] - in[0]) * s + in[0];
    out[1] <== (in[0] - in[1]) * s + in[1];
}

// Root of the binary Poseidon(2) tree above `leaf`; bit i == 1 means the running node is the right child at level i.
// Also returns the leaf index read from the path bits.
template MerkleRootIndex(levels) {
    signal input leaf;
    signal input pathElements[levels];
    signal input pathIndices[levels];
    signal output root;
    signal output index;

    component mux[levels];
    component hash[levels];
    signal acc[levels + 1];
    acc[0] <== 0;

    for (var i = 0; i < levels; i++) {
        mux[i] = DualMux();
        mux[i].in[0] <== i == 0 ? leaf : hash[i - 1].out;
        mux[i].in[1] <== pathElements[i];
        mux[i].s <== pathIndices[i];

        hash[i] = Poseidon(2);
        hash[i].inputs[0] <== mux[i].out[0];
        hash[i].inputs[1] <== mux[i].out[1];

        acc[i + 1] <== acc[i] + pathIndices[i] * (1 << i);
    }

    root <== hash[levels - 1].out;
    index <== acc[levels];
}

// posHash = Poseidon(market, side, size, entryPrice, collateral, entryFunding, salt, takeProfit, stopLoss).
// takeProfit / stopLoss (0 = unset) are the position's own hidden triggers, set when the order is placed.
template PositionHash() {
    signal input market;
    signal input side;
    signal input size;
    signal input entry;
    signal input collateral;
    signal input funding;
    signal input salt;
    signal input tp;
    signal input sl;
    signal output out;

    component h = Poseidon(9);
    h.inputs[0] <== market;
    h.inputs[1] <== side;
    h.inputs[2] <== size;
    h.inputs[3] <== entry;
    h.inputs[4] <== collateral;
    h.inputs[5] <== funding;
    h.inputs[6] <== salt;
    h.inputs[7] <== tp;
    h.inputs[8] <== sl;
    out <== h.out;
}

// 1 when a trigger fires at `price`: long take-profit price >= tp, long stop-loss price <= sl, reversed for a short.
// Unset levels (0) never fire. Inputs are 64-bit.
template TriggerFires() {
    signal input side;
    signal input price;
    signal input tp;
    signal input sl;
    signal output fires;
    signal output anySet;

    component tpSet = NonZero();
    tpSet.in <== tp;
    component slSet = NonZero();
    slSet.in <== sl;
    component geTp = GreaterEqThan(64);
    geTp.in[0] <== price;
    geTp.in[1] <== tp;
    component leTp = LessEqThan(64);
    leTp.in[0] <== price;
    leTp.in[1] <== tp;
    component geSl = GreaterEqThan(64);
    geSl.in[0] <== price;
    geSl.in[1] <== sl;
    component leSl = LessEqThan(64);
    leSl.in[0] <== price;
    leSl.in[1] <== sl;
    signal tpHit;
    tpHit <== leTp.out + side * (geTp.out - leTp.out);
    signal slHit;
    slHit <== geSl.out + side * (leSl.out - geSl.out);
    signal tpFire;
    tpFire <== tpSet.out * tpHit;
    signal slFire;
    slFire <== slSet.out * slHit;
    fires <== tpFire + slFire - tpFire * slFire;
    anySet <== tpSet.out + slSet.out - tpSet.out * slSet.out;
}

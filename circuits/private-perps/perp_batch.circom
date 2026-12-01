pragma circom 2.1.9;

// Calyx Private Perps batch settlement circuit (circuits/private-perps/README.md, SPEC 1.0.0).
//
// One proof settles up to SLOTS hidden orders of one market at one oracle price. It proves, for every slot, that the
// public commitment it consumes opens to a well-formed order or position, computes the new leaf it creates, and adds
// the slot's effect to public per-batch totals. Individual sizes, sides, collateral and payouts never appear on chain;
// only the batch totals do, and the contract moves its books by those totals.
//
// Slot kinds (kind_i, packed into `kinds` = sum kind_i * 8^i):
//   0 NONE      empty slot: consumes nothing, creates nothing.
//   1 OPEN      inCommit = an order note made by the Shield JoinSplit circuit: Poseidon(orderNpk, usdg, collateral) with
//               orderNpk = Poseidon(ORDER_DOMAIN, market, side, size, npk, salt, limit, tp, sl). Charges the open fee,
//               checks leverage and the limit price (0 = market order; a long fills at or below it, a short at or above),
//               and creates the position leaf Poseidon(npk, PERP_TAG, posHash) at the batch price and funding index. The
//               position keeps the order's take-profit / stop-loss (0 = unset).
//   2 CLOSE     inCommit = a close request made by perp_close.circom: Poseidon(CLOSE_DOMAIN, posHash, npkOut, closeSalt,
//               tp, sl). Checks the trigger (tp/sl, 0 = unset; both unset = market close), computes the position's value
//               and creates the cash note Poseidon(npkOut, usdg, payout).
//   3 LIQUIDATE inCommit = the position leaf itself, at public `leafIndex`. Proves its value is below maintenance and
//               publishes its tag Poseidon(TAG_DOMAIN, salt, leafIndex), the same value the owner's close would spend.
//   4 REFUND    inCommit = an order note, as OPEN. Returns the whole collateral as the cash note Poseidon(npk, usdg, coll).
//   5 TRIGGER   inCommit = the position leaf at public `leafIndex`, as LIQUIDATE. Its own take-profit or stop-loss fires
//               at `price`; spends its tag and pays its value to the cash note Poseidon(npk, usdg, payout), the owner key.
//
// Value of a position at `price` (CLOSE and LIQUIDATE):
//   pnl     = size * (price - entry) / entry for a long, size * (entry - price) / entry for a short (floored magnitude)
//   funding = size * (index_now - index_entry) / 1e18, signed, positive means the position owes
//   value   = collateral + pnl - funding - closeFee,  closeFee = floor(size * closeFeeBps / 1e4)
//   payout  = min(max(value, 0), collateral + size) - execFee (execFee capped at what is left)
// LIQUIDATE requires value < floor(size * maintBps / 1e4).
//
// The contract supplies every public parameter (price, funding indices, fees, limits) from its own state and checks the
// public ranges (price < 2^64, indices < 2^127, bps <= 1e4, maxLeverage <= 100, execFee < 2^64, leafIndex < 2^32).

include "./common.circom";

template Slot() {
    // Batch parameters (public in main).
    signal input market;
    signal input usdg;
    signal input price;
    signal input fundLong;
    signal input fundShort;
    signal input maxLeverage;
    signal input openFeeBps;
    signal input closeFeeBps;
    signal input maintBps;
    signal input execFee;
    signal input leafIndex;

    // Kind, one-hot (all zero for NONE).
    signal input isOpen;
    signal input isClose;
    signal input isLiq;
    signal input isRefund;
    signal input isTrig;

    // Order / position data (private).
    signal input side; // 1 long, 0 short
    signal input size; // USDG units of notional
    signal input coll; // OPEN/REFUND: gross collateral of the order; CLOSE/LIQUIDATE: the position's collateral
    signal input entry; // CLOSE/LIQUIDATE: entry price (8 decimals)
    signal input fund; // CLOSE/LIQUIDATE: entry funding index (offset-encoded)
    signal input npk;
    signal input salt;
    signal input npkOut;
    signal input closeSalt;
    signal input tp; // close request triggers (CLOSE)
    signal input sl;
    signal input limit; // order limit price (OPEN, REFUND)
    signal input ptp; // the position's own take-profit / stop-loss (from the order)
    signal input psl;

    signal output kind;
    signal output inCommit;
    signal output outLeaf;
    signal output tag;
    signal output openLong;
    signal output openShort;
    signal output closeLong;
    signal output closeShort;
    signal output unitsOpenLong;
    signal output unitsOpenShort;
    signal output unitsCloseLong;
    signal output unitsCloseShort;
    signal output collateralIn;
    signal output feesIn;
    signal output collateralOut;
    signal output payoutOut;
    signal output execOut;
    signal output refundOut;

    // ---- kind ----
    isOpen * (1 - isOpen) === 0;
    isClose * (1 - isClose) === 0;
    isLiq * (1 - isLiq) === 0;
    isRefund * (1 - isRefund) === 0;
    isTrig * (1 - isTrig) === 0;
    signal any;
    any <== isOpen + isClose + isLiq + isRefund + isTrig;
    any * (1 - any) === 0;
    kind <== isOpen + 2 * isClose + 3 * isLiq + 4 * isRefund + 5 * isTrig;
    signal isLT; // consumes an existing position leaf by index
    isLT <== isLiq + isTrig;
    signal isCL; // closes a position (close, liquidation, trigger)
    isCL <== isClose + isLT;
    signal isOR;
    isOR <== isOpen + isRefund;
    signal isPaid; // pays a position value as a cash note
    isPaid <== isClose + isTrig;

    // leafIndex is only meaningful for a liquidation or a trigger.
    (1 - isLT) * leafIndex === 0;

    // ---- ranges ----
    side * (1 - side) === 0;
    component rSize = Num2Bits(64);
    rSize.in <== size;
    component rColl = Num2Bits(64);
    rColl.in <== coll;
    component rEntry = Num2Bits(64);
    rEntry.in <== entry;
    component rFund = Num2Bits(127);
    rFund.in <== fund;
    component rTp = Num2Bits(64);
    rTp.in <== tp;
    component rSl = Num2Bits(64);
    rSl.in <== sl;
    component rLimit = Num2Bits(64);
    rLimit.in <== limit;
    component rPtp = Num2Bits(64);
    rPtp.in <== ptp;
    component rPsl = Num2Bits(64);
    rPsl.in <== psl;

    // E: price the position is valued against its entry at (OPEN: the batch price; CLOSE/LIQUIDATE: the stored entry).
    signal E;
    E <== price + isCL * (entry - price);
    // The side's funding index now, and the position's entry index (OPEN: now).
    signal curIdx;
    curIdx <== fundShort + side * (fundLong - fundShort);
    signal Fd;
    Fd <== curIdx + isCL * (fund - curIdx);

    // ---- open fee and position collateral ----
    component openFee = DivFloor(64, 14);
    openFee.num <== size * openFeeBps;
    openFee.den <== 10000;
    signal C;
    C <== coll - isOpen * openFee.q;
    component rC = Num2Bits(64); // an open whose collateral does not cover its fee fails here
    rC.in <== C;

    // ---- hashes ----
    component orderNpk = Poseidon(9);
    orderNpk.inputs[0] <== ORDER_DOMAIN();
    orderNpk.inputs[1] <== market;
    orderNpk.inputs[2] <== side;
    orderNpk.inputs[3] <== size;
    orderNpk.inputs[4] <== npk;
    orderNpk.inputs[5] <== salt;
    orderNpk.inputs[6] <== limit;
    orderNpk.inputs[7] <== ptp;
    orderNpk.inputs[8] <== psl;
    component orderCommit = Poseidon(3);
    orderCommit.inputs[0] <== orderNpk.out;
    orderCommit.inputs[1] <== usdg;
    orderCommit.inputs[2] <== coll;

    component posHash = PositionHash();
    posHash.market <== market;
    posHash.side <== side;
    posHash.size <== size;
    posHash.entry <== E;
    posHash.collateral <== C;
    posHash.funding <== Fd;
    posHash.salt <== salt;
    posHash.tp <== ptp;
    posHash.sl <== psl;

    component leaf = Poseidon(3);
    leaf.inputs[0] <== npk;
    leaf.inputs[1] <== PERP_TAG();
    leaf.inputs[2] <== posHash.out;

    component closeCommit = Poseidon(6);
    closeCommit.inputs[0] <== CLOSE_DOMAIN();
    closeCommit.inputs[1] <== posHash.out;
    closeCommit.inputs[2] <== npkOut;
    closeCommit.inputs[3] <== closeSalt;
    closeCommit.inputs[4] <== tp;
    closeCommit.inputs[5] <== sl;

    component tagHash = Poseidon(3);
    tagHash.inputs[0] <== TAG_DOMAIN();
    tagHash.inputs[1] <== salt;
    tagHash.inputs[2] <== leafIndex;

    // ---- value ----
    // Price move in the position's favour, signed.
    component dir = SignedAbs(64);
    dir.x <== (2 * side - 1) * (price - E);
    component gain = DivFloor(128, 64);
    gain.num <== size * dir.abs;
    gain.den <== E;
    signal gainS;
    gainS <== (2 * dir.nonneg - 1) * gain.q;

    // Funding owed since entry, signed (positive: owes).
    component fdiff = SignedAbs(110);
    fdiff.x <== curIdx - Fd;
    component owed = DivFloor(116, 60);
    owed.num <== size * fdiff.abs;
    owed.den <== 1000000000000000000;
    signal owedS;
    owedS <== (2 * fdiff.nonneg - 1) * owed.q;

    component closeFee = DivFloor(64, 14);
    closeFee.num <== size * closeFeeBps;
    closeFee.den <== 10000;

    component V = SignedAbs(130);
    V.x <== C + gainS - owedS - closeFee.q;
    signal posV;
    posV <== V.nonneg * V.abs;

    // pre = min(posV, C + size)
    signal cap;
    cap <== C + size;
    component ltCap = LessThan(131);
    ltCap.in[0] <== posV;
    ltCap.in[1] <== cap;
    signal pre;
    pre <== cap + ltCap.out * (posV - cap);
    // execX = min(pre, execFee); payout = pre - execX
    component ltExec = LessThan(131);
    ltExec.in[0] <== pre;
    ltExec.in[1] <== execFee;
    signal execX;
    execX <== execFee + ltExec.out * (pre - execFee);
    signal payout;
    payout <== pre - execX;

    // ---- liquidation condition: value < maintenance ----
    component maint = DivFloor(64, 14);
    maint.num <== size * maintBps;
    maint.den <== 10000;
    component ltMaint = LessThan(131);
    ltMaint.in[0] <== V.abs;
    ltMaint.in[1] <== maint.q;
    signal healthy; // value >= maintenance
    healthy <== V.nonneg * (1 - ltMaint.out);
    isLiq * healthy === 0;

    // ---- open checks: size > 0 and size <= C * maxLeverage ----
    component sizeNz = NonZero();
    sizeNz.in <== size;
    isOpen * (1 - sizeNz.out) === 0;
    component lev = LessEqThan(72);
    lev.in[0] <== size;
    lev.in[1] <== C * maxLeverage;
    isOpen * (1 - lev.out) === 0;

    // ---- close request trigger: both unset = market close; else its take-profit or stop-loss must fire ----
    component req = TriggerFires();
    req.side <== side;
    req.price <== price;
    req.tp <== tp;
    req.sl <== sl;
    signal triggerOk;
    triggerOk <== (1 - req.anySet) + req.anySet * req.fires;
    isClose * (1 - triggerOk) === 0;

    // ---- position trigger: the position's own take-profit or stop-loss must fire ----
    component own = TriggerFires();
    own.side <== side;
    own.price <== price;
    own.tp <== ptp;
    own.sl <== psl;
    isTrig * (1 - own.fires) === 0;

    // ---- limit price: a long opens at or below it, a short at or above it (0 = market) ----
    component limSet = NonZero();
    limSet.in <== limit;
    component leLim = LessEqThan(64);
    leLim.in[0] <== price;
    leLim.in[1] <== limit;
    component geLim = GreaterEqThan(64);
    geLim.in[0] <== price;
    geLim.in[1] <== limit;
    signal limHit;
    limHit <== geLim.out + side * (leLim.out - geLim.out);
    signal limOk;
    limOk <== (1 - limSet.out) + limSet.out * limHit;
    isOpen * (1 - limOk) === 0;

    // ---- units (notional / price), for the contract's open-interest books ----
    component units = DivFloor(124, 64);
    units.num <== size * 1000000000000000000;
    units.den <== E;

    // ---- outputs ----
    signal inA;
    inA <== isOR * orderCommit.out;
    signal inB;
    inB <== isClose * closeCommit.out;
    inCommit <== inA + inB + isLT * leaf.out;

    // CLOSE pays the key the owner chose; REFUND and TRIGGER pay the position key.
    signal cashNpk;
    cashNpk <== npkOut + (isRefund + isTrig) * (npk - npkOut);
    signal cashAmt;
    cashAmt <== payout + isRefund * (coll - payout);
    component cashLeaf = Poseidon(3);
    cashLeaf.inputs[0] <== cashNpk;
    cashLeaf.inputs[1] <== usdg;
    cashLeaf.inputs[2] <== cashAmt;
    signal outA;
    outA <== isOpen * leaf.out;
    outLeaf <== outA + (isPaid + isRefund) * cashLeaf.out;

    tag <== isLT * tagHash.out;

    signal sL;
    sL <== side * size;
    signal uL;
    uL <== side * units.q;
    openLong <== isOpen * sL;
    openShort <== isOpen * (size - sL);
    closeLong <== isCL * sL;
    closeShort <== isCL * (size - sL);
    unitsOpenLong <== isOpen * uL;
    unitsOpenShort <== isOpen * (units.q - uL);
    unitsCloseLong <== isCL * uL;
    unitsCloseShort <== isCL * (units.q - uL);
    collateralIn <== isOpen * coll;
    feesIn <== isOpen * openFee.q;
    collateralOut <== isCL * C;
    payoutOut <== isPaid * payout;
    signal execA;
    execA <== isPaid * execX;
    execOut <== execA + isLiq * execFee;
    refundOut <== isRefund * coll;
}

template PerpBatch(SLOTS) {
    // Public, in this exact order (pubSignals 0..10, then the per-slot arrays, then the totals).
    signal input market;
    signal input usdg;
    signal input price;
    signal input fundLong;
    signal input fundShort;
    signal input maxLeverage;
    signal input openFeeBps;
    signal input closeFeeBps;
    signal input maintBps;
    signal input execFee;
    signal input kinds;
    signal input inCommit[SLOTS];
    signal input outLeaf[SLOTS];
    signal input tag[SLOTS];
    signal input leafIndex[SLOTS];
    signal input openLong;
    signal input openShort;
    signal input closeLong;
    signal input closeShort;
    signal input unitsOpenLong;
    signal input unitsOpenShort;
    signal input unitsCloseLong;
    signal input unitsCloseShort;
    signal input collateralIn;
    signal input feesIn;
    signal input collateralOut;
    signal input payoutOut;
    signal input execOut;
    signal input refundOut;

    // Private, per slot.
    signal input isOpen[SLOTS];
    signal input isClose[SLOTS];
    signal input isLiq[SLOTS];
    signal input isRefund[SLOTS];
    signal input isTrig[SLOTS];
    signal input side[SLOTS];
    signal input size[SLOTS];
    signal input coll[SLOTS];
    signal input entry[SLOTS];
    signal input fund[SLOTS];
    signal input npk[SLOTS];
    signal input salt[SLOTS];
    signal input npkOut[SLOTS];
    signal input closeSalt[SLOTS];
    signal input tp[SLOTS];
    signal input sl[SLOTS];
    signal input limit[SLOTS];
    signal input ptp[SLOTS];
    signal input psl[SLOTS];

    component s[SLOTS];
    var kindAcc = 0;
    var aOL = 0; var aOS = 0; var aCL = 0; var aCS = 0;
    var aUOL = 0; var aUOS = 0; var aUCL = 0; var aUCS = 0;
    var aCI = 0; var aFI = 0; var aCO = 0; var aPO = 0; var aEO = 0; var aRO = 0;

    for (var i = 0; i < SLOTS; i++) {
        s[i] = Slot();
        s[i].market <== market;
        s[i].usdg <== usdg;
        s[i].price <== price;
        s[i].fundLong <== fundLong;
        s[i].fundShort <== fundShort;
        s[i].maxLeverage <== maxLeverage;
        s[i].openFeeBps <== openFeeBps;
        s[i].closeFeeBps <== closeFeeBps;
        s[i].maintBps <== maintBps;
        s[i].execFee <== execFee;
        s[i].leafIndex <== leafIndex[i];
        s[i].isOpen <== isOpen[i];
        s[i].isClose <== isClose[i];
        s[i].isLiq <== isLiq[i];
        s[i].isRefund <== isRefund[i];
        s[i].isTrig <== isTrig[i];
        s[i].side <== side[i];
        s[i].size <== size[i];
        s[i].coll <== coll[i];
        s[i].entry <== entry[i];
        s[i].fund <== fund[i];
        s[i].npk <== npk[i];
        s[i].salt <== salt[i];
        s[i].npkOut <== npkOut[i];
        s[i].closeSalt <== closeSalt[i];
        s[i].tp <== tp[i];
        s[i].sl <== sl[i];
        s[i].limit <== limit[i];
        s[i].ptp <== ptp[i];
        s[i].psl <== psl[i];

        s[i].inCommit === inCommit[i];
        s[i].outLeaf === outLeaf[i];
        s[i].tag === tag[i];

        kindAcc += s[i].kind * (8 ** i);
        aOL += s[i].openLong; aOS += s[i].openShort; aCL += s[i].closeLong; aCS += s[i].closeShort;
        aUOL += s[i].unitsOpenLong; aUOS += s[i].unitsOpenShort; aUCL += s[i].unitsCloseLong; aUCS += s[i].unitsCloseShort;
        aCI += s[i].collateralIn; aFI += s[i].feesIn; aCO += s[i].collateralOut; aPO += s[i].payoutOut;
        aEO += s[i].execOut; aRO += s[i].refundOut;
    }

    kinds === kindAcc;
    openLong === aOL;
    openShort === aOS;
    closeLong === aCL;
    closeShort === aCS;
    unitsOpenLong === aUOL;
    unitsOpenShort === aUOS;
    unitsCloseLong === aUCL;
    unitsCloseShort === aUCS;
    collateralIn === aCI;
    feesIn === aFI;
    collateralOut === aCO;
    payoutOut === aPO;
    execOut === aEO;
    refundOut === aRO;
}

component main {public [
    market, usdg, price, fundLong, fundShort, maxLeverage, openFeeBps, closeFeeBps, maintBps, execFee, kinds,
    inCommit, outLeaf, tag, leafIndex,
    openLong, openShort, closeLong, closeShort, unitsOpenLong, unitsOpenShort, unitsCloseLong, unitsCloseShort,
    collateralIn, feesIn, collateralOut, payoutOut, execOut, refundOut
]} = PerpBatch(8);

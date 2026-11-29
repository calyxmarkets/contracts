// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {JoinSplitGroth16Verifier} from "./JoinSplitGroth16Verifier.sol";

/// @title JoinSplitVerifier
/// @notice Groth16 verifier of JoinSplit(32) behind the frozen ABI of docs/shield-pool/02-formats.md s5 (SPEC 2.1.0).
///         Words 0..7 of `proof` are a[0], a[1], b[0][0], b[0][1], b[1][0], b[1][1], c[0], c[1] exactly as snarkjs
///         `groth16.exportSolidityCallData` prints them; words 8..23 must be zero, else the proof is rejected.
///         The generated verifier reads its arguments straight from calldata, so the adapter reaches it through a
///         static self-call. No constructor arguments: the deploy script keeps `new JoinSplitVerifier()`.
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

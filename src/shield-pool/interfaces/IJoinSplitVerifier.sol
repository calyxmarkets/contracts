// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

/// @notice Verifier of circuits/shield-pool/joinsplit.circom, JoinSplit(32): the Groth16 adapter (SPEC 2.1.0, D14) keeps
///         this 24-word ABI; words 8..23 must be zero. docs/shield-pool/02-formats.md s5.
interface IJoinSplitVerifier {
    function verifyProof(uint256[24] calldata proof, uint256[8] calldata pubSignals) external view returns (bool);
}
